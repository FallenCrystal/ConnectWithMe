package ws

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	PluginType              = "transport.ws"
	defaultPath             = "/cwm"
	defaultHandshakeTimeout = 5 * time.Second
	defaultDialTimeout      = 5 * time.Second
	defaultMaxMessageBytes  = 65535
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:                 PluginType,
		Category:             contract.CategoryTransport,
		Summary:              "WebSocket binary-frame packet transport (ws/wss)",
		LinkKinds:            contract.LinkKindPacket,
		RequiredOutboundCaps: contract.OutboundCaps{Stream: true},
		NewConfig:            func() any { return defaultListenerConfig() },
		NewPlugin:            func() contract.Plugin { return New() },
		Connectors: []contract.ConnectorSpec{
			{
				HandlerType:     PluginType,
				NewDialSpec:     func() any { return &DialSpec{} },
				NewLocalOptions: func() any { return defaultLocalOptions() },
			},
		},
	})
}

// ListenerConfig configures a transport.ws inbound HTTP/WebSocket listener.
type ListenerConfig struct {
	Listen           string          `json:"listen" jsonschema:"required,description=监听地址，如 127.0.0.1:8080"`
	Path             string          `json:"path,omitempty" jsonschema:"default=/cwm,description=WebSocket 握手 HTTP 路径"`
	HandshakeTimeout schema.Duration `json:"handshake_timeout,omitempty" jsonschema:"default=5s,description=HTTP Upgrade 握手超时时间"`
	MaxMessageBytes  int             `json:"max_message_bytes,omitempty" jsonschema:"default=65535,minimum=1,description=单条 WebSocket 二进制消息最大字节数"`
}

func defaultListenerConfig() *ListenerConfig {
	return &ListenerConfig{
		Path:             defaultPath,
		HandshakeTimeout: schema.Duration(defaultHandshakeTimeout),
		MaxMessageBytes:  defaultMaxMessageBytes,
	}
}

// Validate validates ListenerConfig.
func (c *ListenerConfig) Validate() error {
	host, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("transport.ws: invalid listen address %q: %w", c.Listen, err)
	}
	_ = host
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("transport.ws: invalid listen port in %q", c.Listen)
	}
	if c.Path == "" || !strings.HasPrefix(c.Path, "/") {
		return fmt.Errorf("transport.ws: path must start with '/', got %q", c.Path)
	}
	if c.HandshakeTimeout < 0 {
		return errors.New("transport.ws: handshake_timeout must be non-negative")
	}
	if c.MaxMessageBytes < 1 {
		return fmt.Errorf("transport.ws: max_message_bytes must be >= 1, got %d", c.MaxMessageBytes)
	}
	return nil
}

// MaxReliableFrameBytes implements contract.ReliableFrameCapacityProvider.
func (c *ListenerConfig) MaxReliableFrameBytes() (int, bool) {
	return c.MaxMessageBytes, true
}

// DialSpec describes remote parameters for dialing a transport.ws endpoint.
type DialSpec struct {
	URL string `json:"url" jsonschema:"required,description=ws:// 或 wss:// 地址"`
}

// Validate validates DialSpec.
func (d *DialSpec) Validate() error {
	u, err := url.Parse(d.URL)
	if err != nil {
		return fmt.Errorf("transport.ws: invalid url %q: %w", d.URL, err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return fmt.Errorf("transport.ws: url scheme must be ws or wss, got %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("transport.ws: url %q missing host", d.URL)
	}
	return nil
}

// TargetEndpoints implements contract.TargetEndpointProvider.
func (d DialSpec) TargetEndpoints() []model.EndpointDesc {
	if d.URL == "" {
		return nil
	}
	return []model.EndpointDesc{{
		Kind:      model.EndpointKindURL,
		Value:     d.URL,
		Transport: "ws",
	}}
}

// LocalOptions describes local dial options for transport.ws.
type LocalOptions struct {
	contract.CommonLocalOptions
	Headers     map[string]string `json:"headers,omitempty" jsonschema:"description=自定义握手请求头（仅本地）"`
	DialTimeout schema.Duration   `json:"dial_timeout,omitempty" jsonschema:"default=5s,description=拨号与 WebSocket 握手超时时间"`
}

func defaultLocalOptions() *LocalOptions {
	return &LocalOptions{
		DialTimeout: schema.Duration(defaultDialTimeout),
	}
}

// Plugin implements TransportListener and ConnectorProvider for transport.ws.
type Plugin struct {
	mu         sync.RWMutex
	cfg        ListenerConfig
	instanceID string
	host       contract.NetworkHost
	logger     *slog.Logger
	hostLogger *slog.Logger

	ln        net.Listener
	srv       *http.Server
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// New creates a new transport.ws plugin instance.
func New() *Plugin {
	return &Plugin{
		cfg: *defaultListenerConfig(),
	}
}

func safeHostLogger(h contract.NetworkHost) (l *slog.Logger) {
	if h == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			l = nil
		}
	}()
	return h.Logger()
}

func (p *Plugin) getLogger() *slog.Logger {
	p.mu.RLock()
	l := p.logger
	hl := p.hostLogger
	p.mu.RUnlock()
	if l != nil {
		return l
	}
	if hl != nil {
		return hl
	}
	return slog.Default()
}

func (p *Plugin) Type() string {
	return PluginType
}

// BindNetworkHost binds the runtime NetworkHost.
func (p *Plugin) BindNetworkHost(h contract.NetworkHost) {
	hl := safeHostLogger(h)
	p.mu.Lock()
	p.host = h
	p.hostLogger = hl
	p.mu.Unlock()
}

// Provision stores and validates the listener configuration.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	var cfg ListenerConfig
	switch v := rawCfg.(type) {
	case *ListenerConfig:
		if v != nil {
			cfg = *v
		} else {
			cfg = *defaultListenerConfig()
		}
	case ListenerConfig:
		cfg = v
	default:
		return fmt.Errorf("transport.ws: unexpected config type %T", rawCfg)
	}
	if cfg.Path == "" {
		cfg.Path = defaultPath
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = schema.Duration(defaultHandshakeTimeout)
	}
	if cfg.MaxMessageBytes == 0 {
		cfg.MaxMessageBytes = defaultMaxMessageBytes
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.instanceID = ctx.InstanceID
	if ctx.Logger != nil {
		p.logger = ctx.Logger
	}
	p.mu.Unlock()
	return nil
}

// Listen starts the WebSocket HTTP listener without blocking.
func (p *Plugin) Listen(ctx context.Context, handler contract.InboundRawLinkHandler) error {
	if handler == nil {
		return errors.New("transport.ws: nil inbound handler")
	}

	p.mu.Lock()
	if p.ln != nil {
		p.mu.Unlock()
		return errors.New("transport.ws: listener already started")
	}
	cfg := p.cfg
	sourceID := p.instanceID
	if sourceID == "" {
		sourceID = PluginType
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		p.mu.Unlock()
		p.getLogger().Error("transport.ws listen failed", "local", cfg.Listen, "err", err)
		return err
	}

	logger := p.logger
	if logger == nil {
		logger = p.hostLogger
	}
	if logger == nil {
		logger = slog.Default()
	}
	listenAddr := ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc(cfg.Path, func(w http.ResponseWriter, r *http.Request) {
		wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
		})
		if err != nil {
			logger.Debug("transport.ws upgrade failed",
				"immediate_remote", r.RemoteAddr, "path", cfg.Path, "err", err)
			return
		}
		wsConn.SetReadLimit(int64(cfg.MaxMessageBytes))

		localEP := model.EndpointDesc{
			Kind:      model.EndpointKindIP,
			Value:     listenAddr,
			Transport: "ws",
		}
		remoteKind := model.EndpointKindHostPort
		if _, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			remoteKind = model.EndpointKindIP
		}
		remoteEP := model.EndpointDesc{
			Kind:      remoteKind,
			Value:     r.RemoteAddr,
			Transport: "ws",
		}
		caps := model.LinkCapabilities{
			NativeReliability: model.ReliabilityOrderedStream,
			MaxFrameBytes:     cfg.MaxMessageBytes,
			CostWeight:        100,
		}
		meta := model.NewLinkMeta(model.DirectionInbound, sourceID, localEP, remoteEP, caps)
		meta.SetClaim("transport.ws.http_headers", r.Header.Clone())
		meta.SetClaim("transport.ws.host", r.Host)
		meta.SetClaim("transport.ws.uri", r.RequestURI)

		logger.Debug("transport.ws accepted inbound link",
			"direction", "inbound", "local", localEP.String(), "immediate_remote", remoteEP.String())

		carrier := newWSCarrier(wsConn, cfg.MaxMessageBytes)
		link := &rawLink{meta: meta, packet: carrier}
		// Pass listener ctx (not r.Context(), which HTTP server cancels when ServeHTTP returns).
		go handler(ctx, link)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: cfg.HandshakeTimeout.AsDuration(),
	}
	p.ln = ln
	p.srv = srv
	p.mu.Unlock()

	logger.Info("transport.ws listener ready", "local", listenAddr, "path", cfg.Path)

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		stopCtx := context.AfterFunc(ctx, func() {
			_ = srv.Close()
		})
		defer stopCtx()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			logger.Warn("transport.ws http server exited unexpectedly", "local", listenAddr, "err", err)
		}
	}()

	return nil
}

// Addr returns the listener's bound address, or nil if not listening.
func (p *Plugin) Addr() net.Addr {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ln == nil {
		return nil
	}
	return p.ln.Addr()
}

// Close shuts down the WebSocket HTTP listener.
func (p *Plugin) Close() error {
	var err error
	var closedAddr string
	p.closeOnce.Do(func() {
		p.mu.RLock()
		srv := p.srv
		ln := p.ln
		p.mu.RUnlock()
		if ln != nil {
			closedAddr = ln.Addr().String()
		}
		if srv != nil {
			err = srv.Close()
		} else if ln != nil {
			err = ln.Close()
		}
	})
	p.wg.Wait()
	if closedAddr != "" {
		p.getLogger().Info("transport.ws listener closed", "local", closedAddr)
	}
	return err
}

// Connector returns the CandidateConnector for transport.ws.
func (p *Plugin) Connector(handlerType string) (contract.CandidateConnector, bool) {
	if handlerType != PluginType {
		return nil, false
	}
	return &connector{plugin: p}, true
}

type connector struct {
	plugin *Plugin
}

func (c *connector) Connect(ctx context.Context, _ model.NodeID, rawSpec any, rawLocal any) (contract.RawLink, error) {
	var spec DialSpec
	switch v := rawSpec.(type) {
	case *DialSpec:
		if v != nil {
			spec = *v
		}
	case DialSpec:
		spec = v
	default:
		return nil, fmt.Errorf("transport.ws: unexpected dial spec type %T", rawSpec)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}

	localOpts := *defaultLocalOptions()
	if rawLocal != nil {
		switch v := rawLocal.(type) {
		case *LocalOptions:
			if v != nil {
				localOpts = *v
			}
		case LocalOptions:
			localOpts = v
		default:
			return nil, fmt.Errorf("transport.ws: unexpected local options type %T", rawLocal)
		}
	}

	c.plugin.mu.RLock()
	h := c.plugin.host
	c.plugin.mu.RUnlock()
	if h == nil {
		return nil, errors.New("transport.ws: NetworkHost is not bound")
	}

	ob, ok := h.Outbound(localOpts.Outbound)
	if !ok && localOpts.Outbound == "" {
		ob, ok = h.Outbound("direct")
	}
	if !ok {
		return nil, fmt.Errorf("transport.ws: outbound %q not found", localOpts.Outbound)
	}

	parsedURL, err := url.Parse(spec.URL)
	if err != nil {
		return nil, err
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if d := localOpts.DialTimeout.AsDuration(); d > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}

	var epMu sync.Mutex
	var capturedLocal, capturedRemote model.EndpointDesc

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			kind := model.EndpointKindHostPort
			if _, err := netip.ParseAddrPort(addr); err == nil {
				kind = model.EndpointKindIP
			}
			stream, localEP, immRemote, err := ob.DialStream(dCtx, model.EndpointDesc{
				Kind:      kind,
				Value:     addr,
				Transport: "tcp",
			})
			if err != nil {
				return nil, err
			}
			epMu.Lock()
			capturedLocal = localEP
			capturedRemote = immRemote
			epMu.Unlock()
			return &streamNetConn{
				stream: stream,
				local:  epNetAddr{ep: localEP},
				remote: epNetAddr{ep: immRemote},
			}, nil
		},
	}

	httpClient := &http.Client{Transport: tr}
	hdr := make(http.Header)
	var hostOverride string
	for k, v := range localOpts.Headers {
		if strings.EqualFold(k, "Host") {
			hostOverride = v
			continue
		}
		hdr.Set(k, v)
	}

	wsConn, _, err := websocket.Dial(dialCtx, parsedURL.String(), &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: hdr,
		Host:       hostOverride,
	})
	if err != nil {
		c.plugin.getLogger().Debug("transport.ws outbound dial failed",
			"direction", "outbound", "remote", parsedURL.String(), "outbound", localOpts.Outbound, "err", err)
		return nil, err
	}
	wsConn.SetReadLimit(defaultMaxMessageBytes)

	epMu.Lock()
	localEP := capturedLocal
	remoteEP := capturedRemote
	epMu.Unlock()
	localEP.Transport = "ws"
	remoteEP.Transport = "ws"

	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     defaultMaxMessageBytes,
		CostWeight:        100,
	}
	meta := model.NewLinkMeta(model.DirectionOutbound, PluginType, localEP, remoteEP, caps)
	carrier := newWSCarrier(wsConn, defaultMaxMessageBytes)
	c.plugin.getLogger().Debug("transport.ws outbound link connected",
		"direction", "outbound", "local", localEP.String(), "immediate_remote", remoteEP.String(), "remote", parsedURL.String())
	return &rawLink{meta: meta, packet: carrier}, nil
}

type rawLink struct {
	meta   *model.LinkMeta
	packet contract.FrameCarrier
}

func (l *rawLink) Meta() *model.LinkMeta        { return l.meta }
func (l *rawLink) Stream() contract.RawStream   { return nil }
func (l *rawLink) Packet() contract.FrameCarrier { return l.packet }
func (l *rawLink) Close() error                 { return l.packet.Close() }

type wsCarrier struct {
	conn            *websocket.Conn
	maxMessageBytes int
	closeOnce       sync.Once

	dlMu     sync.Mutex
	deadline time.Time
}

func newWSCarrier(conn *websocket.Conn, maxMessageBytes int) *wsCarrier {
	return &wsCarrier{
		conn:            conn,
		maxMessageBytes: maxMessageBytes,
	}
}

func (c *wsCarrier) MaxFrameBytes() int {
	return c.maxMessageBytes
}

func (c *wsCarrier) SetDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.deadline = t
	c.dlMu.Unlock()
	return nil
}

func (c *wsCarrier) withDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	c.dlMu.Lock()
	dl := c.deadline
	c.dlMu.Unlock()
	if dl.IsZero() {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, dl)
}

func (c *wsCarrier) SendFrame(ctx context.Context, frame *model.Buffer) error {
	if frame == nil {
		return errors.New("transport.ws: nil frame")
	}
	defer frame.Release()

	payload := frame.Bytes()
	if len(payload) > c.maxMessageBytes {
		return contract.ErrFrameTooLarge
	}
	wCtx, cancel := c.withDeadline(ctx)
	defer cancel()
	return c.conn.Write(wCtx, websocket.MessageBinary, payload)
}

func (c *wsCarrier) RecvFrame(ctx context.Context) (*model.Buffer, error) {
	rCtx, cancel := c.withDeadline(ctx)
	defer cancel()

	typ, data, err := c.conn.Read(rCtx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, fmt.Errorf("transport.ws: expected binary message, got %v", typ)
	}
	buf := model.AcquireBuffer(len(data))
	copy(buf.Bytes(), data)
	return buf, nil
}

func (c *wsCarrier) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.conn.CloseNow()
	})
	return err
}

type epNetAddr struct {
	ep model.EndpointDesc
}

func (a epNetAddr) Network() string {
	if a.ep.Transport != "" {
		return a.ep.Transport
	}
	return "tcp"
}

func (a epNetAddr) String() string {
	return a.ep.Value
}

type streamNetConn struct {
	stream contract.RawStream
	local  net.Addr
	remote net.Addr
}

func (c *streamNetConn) Read(b []byte) (int, error)         { return c.stream.Read(b) }
func (c *streamNetConn) Write(b []byte) (int, error)        { return c.stream.Write(b) }
func (c *streamNetConn) Close() error                       { return c.stream.Close() }
func (c *streamNetConn) LocalAddr() net.Addr                { return c.local }
func (c *streamNetConn) RemoteAddr() net.Addr               { return c.remote }
func (c *streamNetConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *streamNetConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *streamNetConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
