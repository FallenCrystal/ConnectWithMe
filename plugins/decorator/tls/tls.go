package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	cryptotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	PluginType = "decorator.tls"

	ModeServer = "server"
	ModeClient = "client"
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryDecorator,
		Summary:   "TLS 1.3 stream decorator for traffic camouflage",
		LinkKinds: contract.LinkKindStream,
		NewConfig: func() any { return &Config{} },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

// Config configures decorator.tls.
type Config struct {
	Mode               string          `json:"mode" jsonschema:"required,enum=server,enum=client,description=TLS 角色模式（server 仅限入站，client 仅限出站）"`
	CertFile           schema.FilePath `json:"cert_file,omitempty" jsonschema:"description=server 模式：PEM 证书文件路径"`
	KeyFile            schema.FilePath `json:"key_file,omitempty" jsonschema:"description=server 模式：PEM 私钥文件路径"`
	AutoSelfSigned     bool            `json:"auto_self_signed,omitempty" jsonschema:"description=server 模式：没有证书时自动生成内存自签证书"`
	ServerName         string          `json:"server_name,omitempty" jsonschema:"description=client 模式：SNI 服务器名称"`
	PinnedCertSHA256   []string        `json:"pinned_cert_sha256,omitempty" jsonschema:"description=client 模式：钉扎证书 SHA-256（hex）列表，配置后忽略 CA 校验"`
	InsecureSkipVerify bool            `json:"insecure_skip_verify,omitempty" jsonschema:"description=client 模式：跳过服务端证书校验"`
}

// AllowedDirections implements contract.DirectionConstraint for Stage 7 semantic validation.
func (c Config) AllowedDirections() (inbound, outbound bool) {
	switch c.Mode {
	case ModeServer:
		return true, false
	case ModeClient:
		return false, true
	default:
		return false, false
	}
}

// Validate validates cross-field TLS configuration rules.
func (c *Config) Validate() error {
	switch c.Mode {
	case ModeServer:
		hasCert := c.CertFile != ""
		hasKey := c.KeyFile != ""
		if hasCert != hasKey {
			return errors.New("decorator.tls: cert_file and key_file must both be set in server mode")
		}
		if !hasCert && !c.AutoSelfSigned {
			return errors.New("decorator.tls: server mode requires cert_file/key_file or auto_self_signed=true")
		}
		if len(c.PinnedCertSHA256) > 0 || c.InsecureSkipVerify {
			return errors.New("decorator.tls: pinned_cert_sha256 and insecure_skip_verify are only valid in client mode")
		}
	case ModeClient:
		if c.CertFile != "" || c.KeyFile != "" || c.AutoSelfSigned {
			return errors.New("decorator.tls: cert_file, key_file, and auto_self_signed are only valid in server mode")
		}
		for i, raw := range c.PinnedCertSHA256 {
			if _, err := parseSHA256Pin(raw); err != nil {
				return fmt.Errorf("decorator.tls: pinned_cert_sha256[%d]: %w", i, err)
			}
		}
	default:
		return fmt.Errorf("decorator.tls: invalid mode %q (must be server or client)", c.Mode)
	}
	return nil
}

func parseSHA256Pin(s string) ([32]byte, error) {
	var out [32]byte
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.ToLower(s), "sha256:")
	s = strings.ReplaceAll(s, ":", "")
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid hex: %w", err)
	}
	if len(b) != sha256.Size {
		return out, fmt.Errorf("expected 32-byte SHA-256 hex (64 chars), got %d bytes", len(b))
	}
	copy(out[:], b)
	return out, nil
}

// Plugin implements contract.LinkDecoratorPlugin for TLS 1.3.
type Plugin struct {
	mu     sync.RWMutex
	cfg    Config
	tlsCfg *cryptotls.Config
	logger *slog.Logger
}

// New creates a new decorator.tls instance.
func New() *Plugin {
	return &Plugin{
		logger: slog.Default(),
	}
}

func (p *Plugin) Type() string {
	return PluginType
}

func buildTLSConfig(ctx contract.ProvisionContext, rawCfg any, logger *slog.Logger) (Config, *cryptotls.Config, error) {
	var cfg Config
	switch v := rawCfg.(type) {
	case *Config:
		if v == nil {
			return Config{}, nil, errors.New("decorator.tls: nil config")
		}
		cfg = *v
	case Config:
		cfg = v
	default:
		return Config{}, nil, fmt.Errorf("decorator.tls: unexpected config type %T", rawCfg)
	}
	cfg.PinnedCertSHA256 = slices.Clone(cfg.PinnedCertSHA256)
	if err := cfg.Validate(); err != nil {
		return Config{}, nil, err
	}

	resolve := func(fp schema.FilePath) string {
		if ctx.ResolvePath != nil {
			return ctx.ResolvePath(fp)
		}
		return string(fp)
	}

	var tlsCfg *cryptotls.Config
	switch cfg.Mode {
	case ModeServer:
		var cert cryptotls.Certificate
		var err error
		if cfg.CertFile != "" {
			certPath := resolve(cfg.CertFile)
			keyPath := resolve(cfg.KeyFile)
			cert, err = cryptotls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return Config{}, nil, fmt.Errorf("decorator.tls: load key pair: %w", err)
			}
			if logger != nil {
				logger.Debug("decorator.tls loaded server certificate", "cert_file", certPath, "key_file", keyPath)
			}
		} else {
			cert, err = generateSelfSignedCert()
			if err != nil {
				return Config{}, nil, fmt.Errorf("decorator.tls: generate self-signed cert: %w", err)
			}
			if logger != nil {
				logger.Debug("decorator.tls generated in-memory self-signed server certificate")
			}
		}
		tlsCfg = &cryptotls.Config{
			Certificates: []cryptotls.Certificate{cert},
			MinVersion:   cryptotls.VersionTLS13,
		}

	case ModeClient:
		pins := make([][32]byte, 0, len(cfg.PinnedCertSHA256))
		for _, raw := range cfg.PinnedCertSHA256 {
			pin, err := parseSHA256Pin(raw)
			if err != nil {
				return Config{}, nil, err
			}
			pins = append(pins, pin)
		}
		tlsCfg = &cryptotls.Config{
			MinVersion:         cryptotls.VersionTLS13,
			ServerName:         cfg.ServerName,
			InsecureSkipVerify: cfg.InsecureSkipVerify || len(pins) > 0,
		}
		if len(pins) > 0 {
			serverName := cfg.ServerName
			pinLogger := logger
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					if pinLogger != nil {
						pinLogger.Warn("decorator.tls peer certificate verification failed",
							"server_name", serverName, "reason", "no_certificate")
					}
					return errors.New("decorator.tls: peer presented no certificates")
				}
				sum := sha256.Sum256(rawCerts[0])
				for i := range pins {
					if subtle.ConstantTimeCompare(sum[:], pins[i][:]) == 1 {
						return nil
					}
				}
				if pinLogger != nil {
					pinLogger.Warn("decorator.tls peer certificate SHA-256 pin mismatch",
						"server_name", serverName, "reason", "pin_mismatch")
				}
				return errors.New("decorator.tls: peer certificate SHA-256 does not match pinned_cert_sha256")
			}
		}
	}
	return cfg, tlsCfg, nil
}

// Provision loads certificates or prepares client verification settings without opening sockets.
func (p *Plugin) Provision(ctx contract.ProvisionContext, rawCfg any) error {
	p.mu.RLock()
	logger := p.logger
	p.mu.RUnlock()
	if ctx.Logger != nil {
		logger = ctx.Logger
	}
	if logger == nil {
		logger = slog.Default()
	}

	cfg, tlsCfg, err := buildTLSConfig(ctx, rawCfg, logger)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.tlsCfg = tlsCfg
	p.logger = logger
	p.mu.Unlock()
	return nil
}

// Reload atomically re-reads PEM certificates or rebuilds client TLS verification settings.
// Any error leaves the existing TLS configuration intact.
func (p *Plugin) Reload(ctx contract.ProvisionContext, rawCfg any) error {
	p.mu.RLock()
	logger := p.logger
	p.mu.RUnlock()
	if ctx.Logger != nil {
		logger = ctx.Logger
	}
	if logger == nil {
		logger = slog.Default()
	}

	cfg, tlsCfg, err := buildTLSConfig(ctx, rawCfg, logger)
	if err != nil {
		logger.Warn("decorator.tls reload failed; keeping previous configuration", "err", err)
		return err
	}

	p.mu.Lock()
	p.cfg = cfg
	p.tlsCfg = tlsCfg
	p.logger = logger
	p.mu.Unlock()

	logger.Info("decorator.tls reloaded",
		"mode", cfg.Mode,
		"cert_file", string(cfg.CertFile),
		"key_file", string(cfg.KeyFile),
		"auto_self_signed", cfg.AutoSelfSigned,
		"pinned_certs", len(cfg.PinnedCertSHA256),
	)
	return nil
}

// Decorate wraps a RawStream in TLS 1.3 and completes the TLS handshake.
func (p *Plugin) Decorate(ctx context.Context, link contract.RawLink) (contract.RawLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if link == nil || link.Meta() == nil {
		return nil, errors.New("decorator.tls: nil link or metadata")
	}
	stream := link.Stream()
	if stream == nil {
		return nil, errors.New("decorator.tls: requires a stream link")
	}

	p.mu.RLock()
	cfg := p.cfg
	tlsCfg := p.tlsCfg
	logger := p.logger
	p.mu.RUnlock()
	if logger == nil {
		logger = slog.Default()
	}

	if tlsCfg == nil {
		return nil, errors.New("decorator.tls: plugin not provisioned")
	}

	effRemote := link.Meta().EffectiveRemote()
	dir := link.Meta().Direction()
	switch cfg.Mode {
	case ModeServer:
		if dir != model.DirectionInbound {
			logger.Warn("decorator.tls direction mismatch", "mode", cfg.Mode, "direction", "outbound", "remote", effRemote.String())
			return nil, errors.New("decorator.tls: server mode only supports inbound links")
		}
	case ModeClient:
		if dir != model.DirectionOutbound {
			logger.Warn("decorator.tls direction mismatch", "mode", cfg.Mode, "direction", "inbound", "remote", effRemote.String())
			return nil, errors.New("decorator.tls: client mode only supports outbound links")
		}
	default:
		return nil, fmt.Errorf("decorator.tls: invalid mode %q", cfg.Mode)
	}

	conn := &streamNetConn{
		stream: stream,
		local:  epNetAddr{ep: link.Meta().Local()},
		remote: epNetAddr{ep: effRemote},
	}

	var tlsConn *cryptotls.Conn
	if cfg.Mode == ModeServer {
		tlsConn = cryptotls.Server(conn, tlsCfg.Clone())
	} else {
		tlsConn = cryptotls.Client(conn, tlsCfg.Clone())
	}

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		logger.Warn("decorator.tls handshake failed",
			"mode", cfg.Mode, "remote", effRemote.String(), "server_name", cfg.ServerName, "err", err)
		return nil, fmt.Errorf("decorator.tls: handshake failed: %w", err)
	}

	logger.Debug("decorator.tls handshake succeeded",
		"mode", cfg.Mode, "remote", effRemote.String(), "server_name", cfg.ServerName)

	return &tlsLink{
		meta:   link.Meta(),
		orig:   link,
		stream: tlsConn,
	}, nil
}

func generateSelfSignedCert() (cryptotls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return cryptotls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return cryptotls.Certificate{}, err
	}
	now := time.Now().Add(-1 * time.Hour)
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "cwm-auto-self-signed",
		},
		NotBefore:             now,
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return cryptotls.Certificate{}, err
	}
	return cryptotls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

type tlsLink struct {
	meta   *model.LinkMeta
	orig   contract.RawLink
	stream contract.RawStream
}

func (l *tlsLink) Meta() *model.LinkMeta         { return l.meta }
func (l *tlsLink) Stream() contract.RawStream    { return l.stream }
func (l *tlsLink) Packet() contract.FrameCarrier { return nil }
func (l *tlsLink) Close() error {
	if l.stream != nil {
		return l.stream.Close()
	}
	if l.orig != nil {
		return l.orig.Close()
	}
	return nil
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
