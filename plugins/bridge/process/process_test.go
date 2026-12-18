package process

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/bridge/protocol"
)

// TestHelperProcess acts as the external plugin binary when invoked with CWM_BRIDGE_HELPER=1.
// Works identically on Linux, macOS, and Windows with zero external toolchain dependencies.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("CWM_BRIDGE_HELPER") != "1" {
		return
	}
	os.Exit(runHelperProcess(os.Args))
}

func runHelperProcess(argv []string) int {
	// Parse args after "--"
	var args []string
	for i, a := range argv {
		if a == "--" {
			args = argv[i+1:]
			break
		}
	}
	mode := "echo"
	if len(args) > 0 {
		mode = args[0]
	}
	markerFile := ""
	if len(args) > 1 {
		markerFile = args[1]
	}

	fmt.Fprintln(os.Stderr, `{"level":"info","msg":"helper starting"}`)
	fmt.Fprintf(os.Stderr, "helper mode=%s args=%q\n", mode, args)

	var cfgMap map[string]any
	svcPullIdx := make(map[uint64]int)
	crashedOnce := false
	if markerFile != "" {
		if _, err := os.Stat(markerFile); err == nil {
			crashedOnce = true
		}
	}

	writeResp := func(id uint64, result any, rpcErr *protocol.RPCError) error {
		var rawRes json.RawMessage
		if result != nil {
			b, err := json.Marshal(result)
			if err != nil {
				return err
			}
			rawRes = b
		}
		respBytes, err := json.Marshal(protocol.Response{
			V:      protocol.ProtocolVersion,
			ID:     id,
			Result: rawRes,
			Error:  rpcErr,
		})
		if err != nil {
			return err
		}
		return protocol.WriteFrame(os.Stdout, respBytes, protocol.DefaultMaxPayloadBytes)
	}

	for {
		raw, err := protocol.ReadFrame(os.Stdin, protocol.DefaultMaxPayloadBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "helper read error: %v\n", err)
			return 1
		}

		var req protocol.Request
		if err := json.Unmarshal(raw, &req); err != nil {
			_ = writeResp(0, nil, &protocol.RPCError{Code: protocol.ErrCodeInvalidRequest, Message: err.Error()})
			continue
		}

		if req.ID == 0 && req.Method == protocol.MethodBridgeCancel {
			fmt.Fprintln(os.Stderr, `{"level":"warn","msg":"received bridge.cancel"}`)
			continue
		}

		switch req.Method {
		case protocol.MethodBridgeInit:
			var p protocol.InitParams
			_ = json.Unmarshal(req.Params, &p)
			if len(p.Config) > 0 {
				_ = json.Unmarshal(p.Config, &cfgMap)
			}
			_ = writeResp(req.ID, protocol.InitResult{
				ProtocolVersion: protocol.ProtocolVersion,
				PluginName:      "test-helper-" + mode,
				PluginVersion:   "1.0.0",
			}, nil)

		case protocol.MethodBridgePing:
			if mode == "crash_always" {
				return 2
			}
			if mode == "crash_once" && !crashedOnce {
				if markerFile != "" {
					_ = os.WriteFile(markerFile, []byte("crashed"), 0o600)
				}
				return 1
			}
			if mode == "slow" {
				time.Sleep(2 * time.Second)
			}
			if mode == "corrupt_stdout" && !crashedOnce {
				if markerFile != "" {
					_ = os.WriteFile(markerFile, []byte("corrupted"), 0o600)
				}
				// Write an oversized/garbage length header to desynchronize stdout framing,
				// then stay alive holding stderr open to verify the host terminates and recovers.
				_, _ = os.Stdout.Write([]byte{0x7F, 0xFF, 0xFF, 0xFF})
				time.Sleep(30 * time.Second)
				return 0
			}
			if mode == "dump_env" {
				envMap := make(map[string]string)
				for _, kv := range os.Environ() {
					if k, v, ok := strings.Cut(kv, "="); ok {
						envMap[k] = v
					}
				}
				_ = writeResp(req.ID, map[string]any{"ok": true, "env": envMap}, nil)
				continue
			}
			if mode == "echo_args" {
				_ = writeResp(req.ID, map[string]any{"ok": true, "args": args}, nil)
				continue
			}
			_ = writeResp(req.ID, protocol.PingResult{OK: true}, nil)

		case protocol.MethodBridgeShutdown:
			if mode == "ignore_shutdown" {
				// Deliberately hang until killed by host.
				time.Sleep(30 * time.Second)
				return 0
			}
			_ = writeResp(req.ID, protocol.ShutdownResult{OK: true}, nil)
			return 0

		case protocol.MethodCodecOpen:
			_ = writeResp(req.ID, protocol.CodecOpenResult{OK: true}, nil)

		case protocol.MethodCodecClose:
			_ = writeResp(req.ID, protocol.CodecCloseResult{OK: true}, nil)

		case protocol.MethodCodecEncode:
			var p protocol.CodecTransformParams
			_ = json.Unmarshal(req.Params, &p)
			if string(p.Data) == "TRIGGER_RESET" {
				_ = writeResp(req.ID, protocol.CodecTransformResult{ResetCode: 3}, nil)
				continue
			}
			if mode == "codec_split" {
				parts := bytes.Split(p.Data, []byte("|"))
				frames := make([]protocol.FrameDTO, 0, len(parts))
				for _, part := range parts {
					frames = append(frames, protocol.FrameDTO{
						Proto:   "codec/split-v1",
						Headers: map[string]string{"split": "yes"},
						Data:    bytes.ToUpper(part),
					})
				}
				_ = writeResp(req.ID, protocol.CodecTransformResult{Frames: frames}, nil)
				continue
			}
			// Reversible XOR with 0x5A
			out := make([]byte, len(p.Data))
			for i, b := range p.Data {
				out[i] = b ^ 0x5A
			}
			_ = writeResp(req.ID, protocol.CodecTransformResult{
				Frames: []protocol.FrameDTO{{Proto: "codec/external-process-v1", Headers: p.Headers, Data: out}},
			}, nil)

		case protocol.MethodCodecDecode:
			var p protocol.CodecTransformParams
			_ = json.Unmarshal(req.Params, &p)
			if mode == "codec_split" {
				_ = writeResp(req.ID, protocol.CodecTransformResult{
					Frames: []protocol.FrameDTO{{Proto: model.ProtoRawBytes, Headers: p.Headers, Data: bytes.ToLower(p.Data)}},
				}, nil)
				continue
			}
			out := make([]byte, len(p.Data))
			for i, b := range p.Data {
				out[i] = b ^ 0x5A
			}
			_ = writeResp(req.ID, protocol.CodecTransformResult{
				Frames: []protocol.FrameDTO{{Proto: model.ProtoRawBytes, Headers: p.Headers, Data: out}},
			}, nil)

		case protocol.MethodDecoratorDecorate:
			var p protocol.DecorateParams
			_ = json.Unmarshal(req.Params, &p)
			if strings.HasPrefix(p.Meta.EffectiveRemote.Value, "198.51.100.") {
				_ = writeResp(req.ID, protocol.DecorateResult{
					Allow:      false,
					DenyCode:   protocol.ErrCodeDenied,
					DenyReason: "blocked by external decorator policy",
				}, nil)
				continue
			}
			if mode == "decorator_untrusted_obs" {
				_ = writeResp(req.ID, protocol.DecorateResult{
					Allow: true,
					Observation: &protocol.ObservedEndpointInput{
						Endpoint:        model.EndpointDesc{Kind: model.EndpointKindIP, Value: "1.2.3.4:1111"},
						RequestVerified: true,
					},
				}, nil)
				continue
			}
			res := protocol.DecorateResult{
				Allow: true,
				SetClaims: map[string]any{
					"inspected":    "true",
					"secret_token": "should-be-dropped",
				},
			}
			if bytes.HasPrefix(p.Preamble, []byte("MAGIC:")) {
				res.ConsumePreamble = 6
				res.PrependInbound = []byte("DECORATED:")
				res.WritePreamble = []byte("HELLO-OUT")
				res.Observation = &protocol.ObservedEndpointInput{
					Endpoint:        model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.88:7777", Transport: "tcp"},
					RequestVerified: true,
					Note:            "from-magic-header",
				}
			}
			_ = writeResp(req.ID, res, nil)

		case protocol.MethodServiceOpen:
			var p protocol.ServiceOpenParams
			_ = json.Unmarshal(req.Params, &p)
			if p.Spec.Metadata["reject"] == "yes" {
				_ = writeResp(req.ID, protocol.ServiceOpenResult{Accept: false, ResetCode: 5}, nil)
				continue
			}
			if mode == "service_pull" {
				svcPullIdx[p.Handle] = 0
				_ = writeResp(req.ID, protocol.ServiceOpenResult{
					Accept:        true,
					InitialWrites: []protocol.ServiceWriteDTO{{Data: []byte("INIT:")}},
					HasMore:       true,
				}, nil)
				continue
			}
			_ = writeResp(req.ID, protocol.ServiceOpenResult{Accept: true}, nil)

		case protocol.MethodServiceRead:
			var p protocol.ServiceReadParams
			_ = json.Unmarshal(req.Params, &p)
			idx := svcPullIdx[p.Handle]
			svcPullIdx[p.Handle] = idx + 1
			switch idx {
			case 0:
				_ = writeResp(req.ID, protocol.ServiceReadResult{
					Writes:  []protocol.ServiceWriteDTO{{Data: []byte("CHUNK1:")}},
					HasMore: true,
				}, nil)
			default:
				_ = writeResp(req.ID, protocol.ServiceReadResult{
					Writes: []protocol.ServiceWriteDTO{{Data: []byte("CHUNK2")}},
					EOF:    true,
					Close:  true,
				}, nil)
			}

		case protocol.MethodServiceWrite:
			var p protocol.ServiceWriteParams
			_ = json.Unmarshal(req.Params, &p)
			var writes []protocol.ServiceWriteDTO
			if len(p.Data) > 0 {
				prefix := "ECHO:"
				if s, ok := cfgMap["prefix"].(string); ok && s != "" {
					prefix = s
				}
				writes = append(writes, protocol.ServiceWriteDTO{
					Proto:   p.Proto,
					Headers: map[string]string{"x-echo": "1"},
					Data:    append([]byte(prefix), p.Data...),
				})
			}
			_ = writeResp(req.ID, protocol.ServiceWriteResult{
				Writes:     writes,
				CloseWrite: p.EOF,
				Close:      p.EOF,
			}, nil)

		case protocol.MethodServiceClose:
			var p protocol.ServiceCloseParams
			_ = json.Unmarshal(req.Params, &p)
			delete(svcPullIdx, p.Handle)
			_ = writeResp(req.ID, protocol.ServiceCloseResult{OK: true}, nil)

		default:
			_ = writeResp(req.ID, nil, &protocol.RPCError{
				Code:    protocol.ErrCodeMethodNotFound,
				Message: "unknown method: " + req.Method,
			})
		}
	}
}

func helperProcessConfig(mode string, extraArgs ...string) ProcessConfig {
	cfg := defaultProcessConfig()
	cfg.Command = schema.FilePath(os.Args[0])
	args := []string{"-test.run=^TestHelperProcess$", "--", mode}
	args = append(args, extraArgs...)
	cfg.Args = args
	cfg.Env = map[string]string{"CWM_BRIDGE_HELPER": "1"}
	cfg.StartupTimeout = schema.Duration(5 * time.Second)
	cfg.CallTimeout = schema.Duration(3 * time.Second)
	cfg.ShutdownTimeout = schema.Duration(2 * time.Second)
	cfg.RestartBackoff = schema.Duration(50 * time.Millisecond)
	return cfg
}

// --- Test Harness Fakes (Channel, RawLink, NetworkHost, Log Capture) ---

type logRecord struct {
	Level slog.Level
	Msg   string
	Attrs map[string]any
}

type captureHandler struct {
	mu      sync.Mutex
	records []logRecord
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, logRecord{Level: r.Level, Msg: r.Message, Attrs: attrs})
	h.mu.Unlock()
	return nil
}
func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureHandler) hasMessage(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		if strings.Contains(r.Msg, substr) {
			return true
		}
	}
	return false
}

// pipeChannel implements a bidirectional in-memory contract.Channel pair for tests.
type pipeChannel struct {
	id     model.ChannelID
	spec   contract.ChannelOpenSpec
	peer   model.PeerIdentity
	pr     *io.PipeReader
	pw     *io.PipeWriter
	inEnv  chan contract.Envelope
	outEnv chan contract.Envelope

	mu        sync.Mutex
	closed    bool
	resetCode atomic.Uint32
}

func newPipeChannelPair(delivery model.DeliverySemantic, proto string, meta map[string]string) (*pipeChannel, *pipeChannel) {
	r1, w2 := io.Pipe()
	r2, w1 := io.Pipe()
	env1 := make(chan contract.Envelope, 32)
	env2 := make(chan contract.Envelope, 32)
	spec := contract.ChannelOpenSpec{
		TargetNode:   "n_peer_test",
		ServiceID:    "bridge-test-svc",
		Delivery:     delivery,
		PayloadProto: proto,
		Metadata:     meta,
	}
	peer := model.PeerIdentity{NodeID: "n_peer_test", DisplayName: "TestPeer"}
	a := &pipeChannel{id: 1, spec: spec, peer: peer, pr: r1, pw: w1, inEnv: env1, outEnv: env2}
	b := &pipeChannel{id: 1, spec: spec, peer: peer, pr: r2, pw: w2, inEnv: env2, outEnv: env1}
	return a, b
}

func (c *pipeChannel) ID() model.ChannelID            { return c.id }
func (c *pipeChannel) Spec() contract.ChannelOpenSpec { return c.spec }
func (c *pipeChannel) Peer() model.PeerIdentity     { return c.peer }

func (c *pipeChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrClosed
	}
	select {
	case c.outEnv <- env:
		return nil
	case <-ctx.Done():
		if env.Payload != nil {
			env.Payload.Release()
		}
		return ctx.Err()
	}
}

func (c *pipeChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	select {
	case env, ok := <-c.inEnv:
		if !ok {
			return contract.Envelope{}, io.EOF
		}
		return env, nil
	case <-ctx.Done():
		return contract.Envelope{}, ctx.Err()
	}
}

func (c *pipeChannel) AsStream() (contract.HalfClosableStream, error) {
	if c.spec.Delivery == model.DeliveryUnreliableMessage {
		return nil, contract.ErrStreamNotSupported
	}
	return &pipeStream{ch: c}, nil
}

func (c *pipeChannel) Reset(code uint32) error {
	c.resetCode.Store(code)
	return c.Close()
}

func (c *pipeChannel) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	_ = c.pw.Close()
	_ = c.pr.Close()
	close(c.outEnv)
	return nil
}

type pipeStream struct{ ch *pipeChannel }

func (s *pipeStream) Read(p []byte) (int, error)  { return s.ch.pr.Read(p) }
func (s *pipeStream) Write(p []byte) (int, error) { return s.ch.pw.Write(p) }
func (s *pipeStream) CloseWrite() error           { return s.ch.pw.Close() }
func (s *pipeStream) Close() error                { return s.ch.Close() }

type fakeEvSub struct {
	ch   chan contract.RuntimeEvent
	once sync.Once
}

func (s *fakeEvSub) close() {
	s.once.Do(func() { close(s.ch) })
}

type fakeNetworkHost struct {
	contract.NetworkHost
	mu      sync.Mutex
	desc    model.ServiceDescriptor
	handler contract.InboundServiceHandler
	pubCnt  int
	unpub   bool
	evSubs  []*fakeEvSub
}

func (h *fakeNetworkHost) SubscribeEvents(_ ...contract.EventType) (<-chan contract.RuntimeEvent, func()) {
	sub := &fakeEvSub{ch: make(chan contract.RuntimeEvent, 4)}
	h.mu.Lock()
	h.evSubs = append(h.evSubs, sub)
	h.mu.Unlock()
	return sub.ch, sub.close
}

func (h *fakeNetworkHost) CloseEvents() {
	h.mu.Lock()
	subs := h.evSubs
	h.evSubs = nil
	h.mu.Unlock()
	for _, sub := range subs {
		sub.close()
	}
}

func (h *fakeNetworkHost) PublishService(desc model.ServiceDescriptor, _ []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	h.mu.Lock()
	h.desc = desc
	h.handler = handler
	h.pubCnt++
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		h.unpub = true
		h.mu.Unlock()
	}, nil
}

type fakeRawStream struct {
	mu sync.Mutex
	r  *bytes.Buffer
	w  *bytes.Buffer
}

func (s *fakeRawStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.r.Len() == 0 {
		return 0, io.EOF
	}
	return s.r.Read(p)
}
func (s *fakeRawStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
func (s *fakeRawStream) Close() error                       { return nil }
func (s *fakeRawStream) SetDeadline(_ time.Time) error      { return nil }
func (s *fakeRawStream) SetReadDeadline(_ time.Time) error  { return nil }
func (s *fakeRawStream) SetWriteDeadline(_ time.Time) error { return nil }

type fakeRawLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *fakeRawLink) Meta() *model.LinkMeta         { return l.meta }
func (l *fakeRawLink) Stream() contract.RawStream    { return l.stream }
func (l *fakeRawLink) Packet() contract.FrameCarrier { return nil }
func (l *fakeRawLink) Close() error                  { return nil }

// --- Tests ---

func TestProcessSchemaRegistrationAndFilePathTracking(t *testing.T) {
	reg := registry.Default()
	for _, typ := range []string{TypeCodec, TypeDecorator, TypeService} {
		spec, ok := reg.Lookup(typ)
		if !ok {
			t.Fatalf("plugin %q not registered in default registry", typ)
		}
		if err := schema.ValidateStructTags(spec.NewConfig()); err != nil {
			t.Fatalf("ValidateStructTags(%s): %v", typ, err)
		}
	}

	// Build full Draft 2020-12 SchemaBundle (Strict, Editor, Template) and validate against meta-schema.
	all := reg.All()
	inputs := make([]schema.PluginSchemaInput, 0, len(all))
	for _, sp := range all {
		inputs = append(inputs, schema.PluginSchemaInput{
			Type:         sp.Type,
			Category:     string(sp.Category),
			Summary:      sp.Summary,
			ConfigSample: sp.NewConfig(),
		})
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, inputs)
	if err != nil {
		t.Fatalf("GenerateSchemas: %v", err)
	}
	for name, s := range map[string]*struct{ raw func() ([]byte, error) }{
		"strict":   {bundle.StrictJSON},
		"editor":   {bundle.EditorJSON},
		"template": {bundle.TemplateJSON},
	} {
		raw, err := s.raw()
		if err != nil {
			t.Fatalf("%s JSON: %v", name, err)
		}
		if !bytes.Contains(raw, []byte(`"codec.external_process"`)) ||
			!bytes.Contains(raw, []byte(`"decorator.external_process"`)) ||
			!bytes.Contains(raw, []byte(`"service.external_process"`)) {
			t.Fatalf("%s schema missing external_process plugin definitions", name)
		}
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(strict): %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(editor): %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(template): %v", err)
	}

	// Verify schema marks command as format=cwm-file-path (for cwm bundle).
	pluginDoc, err := schema.GeneratePluginSchema(schema.PluginSchemaInput{
		Type:         TypeService,
		Category:     string(contract.CategoryService),
		ConfigSample: NewServiceConfig(),
	})
	if err != nil {
		t.Fatalf("GeneratePluginSchema: %v", err)
	}
	if !bytes.Contains(pluginDoc, []byte(`"cwm-file-path"`)) {
		t.Fatalf("expected cwm-file-path format in service.external_process schema:\n%s", string(pluginDoc))
	}
}

func TestCodecExternalProcessStreamAndMessage(t *testing.T) {
	logCap := &captureHandler{}
	logger := slog.New(logCap)

	// 1. Stream mode XOR round-trip
	p := NewCodec()
	cfg := NewCodecConfig()
	cfg.ProcessConfig = helperProcessConfig("codec")
	if err := p.Provision(contract.ProvisionContext{
		NetworkID:  "default",
		InstanceID: "codec-ext-1",
		Logger:     logger,
	}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() {
		if err := p.Stop(context.Background()); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	a, b := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, nil)
	wrappedA, err := p.WrapChannel(context.Background(), a, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel A: %v", err)
	}
	wrappedB, err := p.WrapChannel(context.Background(), b, contract.CodecSideProvider)
	if err != nil {
		t.Fatalf("WrapChannel B: %v", err)
	}

	streamA, err := wrappedA.AsStream()
	if err != nil {
		t.Fatalf("AsStream A: %v", err)
	}
	streamB, err := wrappedB.AsStream()
	if err != nil {
		t.Fatalf("AsStream B: %v", err)
	}

	const msg = "Hello External Process Codec!"
	go func() {
		_, _ = streamA.Write([]byte(msg))
		_ = streamA.CloseWrite()
	}()
	got, err := io.ReadAll(streamB)
	if err != nil {
		t.Fatalf("ReadAll B: %v", err)
	}
	if string(got) != msg {
		t.Fatalf("round-trip mismatch: got %q, want %q", string(got), msg)
	}
	_ = wrappedA.Close()
	_ = wrappedB.Close()

	if !logCap.hasMessage("helper starting") {
		t.Fatal("expected structured stderr log captured into slog")
	}

	// 2. Message mode with multi-frame split & reset propagation
	pSplit := NewCodec()
	cfgSplit := NewCodecConfig()
	cfgSplit.ProcessConfig = helperProcessConfig("codec_split")
	cfgSplit.RequiredDelivery = model.DeliveryReliableMessage
	cfgSplit.InternalProto = "codec/split-v1"
	if err := pSplit.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "codec-split", Logger: logger}, cfgSplit); err != nil {
		t.Fatalf("Provision split: %v", err)
	}
	defer func() { _ = pSplit.Stop(context.Background()) }()

	ma, mb := newPipeChannelPair(model.DeliveryReliableMessage, "codec/split-v1", nil)
	wma, err := pSplit.WrapChannel(context.Background(), ma, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel ma: %v", err)
	}
	buf := model.AcquireBuffer(len("alpha|beta"))
	copy(buf.Bytes(), "alpha|beta")
	if err := wma.SendEnvelope(context.Background(), contract.Envelope{Proto: model.ProtoRawBytes, Payload: buf}); err != nil {
		t.Fatalf("SendEnvelope split: %v", err)
	}
	e1, err := mb.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope 1: %v", err)
	}
	if string(e1.Payload.Bytes()) != "ALPHA" || e1.Headers["split"] != "yes" {
		t.Fatalf("unexpected frame 1: %q headers=%v", string(e1.Payload.Bytes()), e1.Headers)
	}
	e1.Payload.Release()

	e2, err := mb.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope 2: %v", err)
	}
	if string(e2.Payload.Bytes()) != "BETA" {
		t.Fatalf("unexpected frame 2: %q", string(e2.Payload.Bytes()))
	}
	e2.Payload.Release()

	// Reset code 3 -> ErrFrameTooLarge
	resetBuf := model.AcquireBuffer(len("TRIGGER_RESET"))
	copy(resetBuf.Bytes(), "TRIGGER_RESET")
	err = wma.SendEnvelope(context.Background(), contract.Envelope{Payload: resetBuf})
	if !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge on ResetCode=3, got %v", err)
	}
	if ma.resetCode.Load() != 3 {
		t.Fatalf("expected inner channel Reset(3), got %d", ma.resetCode.Load())
	}

	// 3. Unreliable message mode rejects AsStream
	ua, _ := newPipeChannelPair(model.DeliveryUnreliableMessage, model.ProtoRawDatagram, nil)
	wua, err := p.WrapChannel(context.Background(), ua, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel unreliable: %v", err)
	}
	if _, err := wua.AsStream(); !errors.Is(err, contract.ErrStreamNotSupported) {
		t.Fatalf("expected ErrStreamNotSupported, got %v", err)
	}
	_ = wua.Close()
}

func TestDecoratorExternalProcessInspectPreambleAndTrust(t *testing.T) {
	p := NewDecorator()
	cfg := NewDecoratorConfig()
	cfg.ProcessConfig = helperProcessConfig("decorator")
	cfg.Direction = "inbound"
	cfg.TrustedCIDRs = schema.CIDRList{schema.CIDR(netip.MustParsePrefix("127.0.0.0/8"))}
	cfg.UntrustedAction = "reject"
	cfg.PeekBytes = 6
	cfg.PeekExact = true
	if err := p.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "dec-ext-1"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer func() { _ = p.Stop(context.Background()) }()

	// AllowedDirections check
	inOK, outOK := cfg.AllowedDirections()
	if !inOK || outOK {
		t.Fatalf("expected inbound=true outbound=false, got %v/%v", inOK, outOK)
	}

	// 1. Denied remote IP
	deniedMeta := model.NewLinkMeta(
		model.DirectionInbound, "inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.42:1234"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	_, err := p.Decorate(context.Background(), &fakeRawLink{
		meta:   deniedMeta,
		stream: &fakeRawStream{r: bytes.NewBufferString("ABCDEF"), w: &bytes.Buffer{}},
	})
	if err == nil || !strings.Contains(err.Error(), "blocked by external decorator policy") {
		t.Fatalf("expected deny error, got %v", err)
	}

	// 2. Trusted hop with preamble strip + prepend + write + verified observation + redacted claim
	trustedMeta := model.NewLinkMeta(
		model.DirectionInbound, "inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:54321", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer should-never-leak")
	trustedMeta.SetClaim("transport.ws.http_headers", hdr)

	rawStream := &fakeRawStream{r: bytes.NewBufferString("MAGIC:REST_OF_STREAM"), w: &bytes.Buffer{}}
	outLink, err := p.Decorate(context.Background(), &fakeRawLink{meta: trustedMeta, stream: rawStream})
	if err != nil {
		t.Fatalf("Decorate trusted failed: %v", err)
	}
	if trustedMeta.EffectiveRemote().Value != "203.0.113.88:7777" {
		t.Fatalf("expected verified effective remote, got %+v", trustedMeta.EffectiveRemote())
	}
	if rawStream.w.String() != "HELLO-OUT" {
		t.Fatalf("expected WritePreamble HELLO-OUT, got %q", rawStream.w.String())
	}
	gotStream, err := io.ReadAll(outLink.Stream())
	if err != nil {
		t.Fatalf("ReadAll decorated stream: %v", err)
	}
	if string(gotStream) != "DECORATED:REST_OF_STREAM" {
		t.Fatalf("unexpected decorated stream: %q", string(gotStream))
	}
	if v, ok := trustedMeta.Claim("decorator.external_process.inspected"); !ok || v != "true" {
		t.Fatalf("expected prefixed claim inspected=true, got ok=%v v=%v", ok, v)
	}
	if _, ok := trustedMeta.Claim("decorator.external_process.secret_token"); ok {
		t.Fatal("sensitive claim should have been dropped")
	}

	// 3. Untrusted hop attempting to forge verified observation -> ErrUntrustedProxySource
	pUntrusted := NewDecorator()
	cfgU := NewDecoratorConfig()
	cfgU.ProcessConfig = helperProcessConfig("decorator_untrusted_obs")
	cfgU.TrustedCIDRs = schema.CIDRList{schema.CIDR(netip.MustParsePrefix("127.0.0.0/8"))}
	cfgU.UntrustedAction = "reject"
	if err := pUntrusted.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "dec-untrusted"}, cfgU); err != nil {
		t.Fatalf("Provision untrusted: %v", err)
	}
	defer func() { _ = pUntrusted.Stop(context.Background()) }()

	untrustedMeta := model.NewLinkMeta(
		model.DirectionInbound, "inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:9999"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	_, err = pUntrusted.Decorate(context.Background(), &fakeRawLink{meta: untrustedMeta})
	if !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
}

func TestServiceExternalProcessEchoPullAndMessage(t *testing.T) {
	// 1. Stream echo service with concurrent channels
	svc := NewService()
	cfg := NewServiceConfig()
	cfg.ProcessConfig = helperProcessConfig("service")
	cfg.ConfigJSON = map[string]any{"prefix": "SVC:"}
	cfg.ServiceID = "ext-echo"
	if err := svc.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "svc-ext-1"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	host := &fakeNetworkHost{}
	svc.BindNetworkHost(host)
	if err := svc.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = svc.Stop(context.Background()) }()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			clientCh, serverCh := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, nil)
			go host.handler(context.Background(), serverCh)

			stream, err := clientCh.AsStream()
			if err != nil {
				t.Errorf("AsStream %d: %v", idx, err)
				return
			}
			msg := fmt.Sprintf("hello-%d", idx)
			go func() {
				_, _ = stream.Write([]byte(msg))
				_ = stream.CloseWrite()
			}()
			got, err := io.ReadAll(stream)
			if err != nil {
				t.Errorf("ReadAll %d: %v", idx, err)
				return
			}
			if string(got) != "SVC:"+msg {
				t.Errorf("client %d: got %q, want %q", idx, string(got), "SVC:"+msg)
			}
		}(i)
	}
	wg.Wait()

	// Reject channel test
	rejClient, rejServer := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, map[string]string{"reject": "yes"})
	host.handler(context.Background(), rejServer)
	if rejServer.resetCode.Load() != 5 {
		t.Fatalf("expected reset code 5 on rejected channel, got %d", rejServer.resetCode.Load())
	}
	_ = rejClient.Close()

	// 2. Pull-streaming service (service.open + service.read + service.close)
	pullSvc := NewService()
	pullCfg := NewServiceConfig()
	pullCfg.ProcessConfig = helperProcessConfig("service_pull")
	pullCfg.ServiceID = "ext-pull"
	if err := pullSvc.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "svc-pull"}, pullCfg); err != nil {
		t.Fatalf("Provision pull: %v", err)
	}
	pullHost := &fakeNetworkHost{}
	pullSvc.BindNetworkHost(pullHost)
	if err := pullSvc.Start(context.Background()); err != nil {
		t.Fatalf("Start pull: %v", err)
	}
	defer func() { _ = pullSvc.Stop(context.Background()) }()

	pc, ps := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, nil)
	go pullHost.handler(context.Background(), ps)
	pStream, _ := pc.AsStream()
	pullGot, err := io.ReadAll(pStream)
	if err != nil {
		t.Fatalf("ReadAll pull: %v", err)
	}
	if string(pullGot) != "INIT:CHUNK1:CHUNK2" {
		t.Fatalf("pull mismatch: got %q, want %q", string(pullGot), "INIT:CHUNK1:CHUNK2")
	}

	// 3. Message mode (reliable_message)
	msgSvc := NewService()
	msgCfg := NewServiceConfig()
	msgCfg.ProcessConfig = helperProcessConfig("service")
	msgCfg.ServiceID = "ext-msg"
	msgCfg.Delivery = model.DeliveryReliableMessage
	if err := msgSvc.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "svc-msg"}, msgCfg); err != nil {
		t.Fatalf("Provision msg: %v", err)
	}
	msgHost := &fakeNetworkHost{}
	msgSvc.BindNetworkHost(msgHost)
	if err := msgSvc.Start(context.Background()); err != nil {
		t.Fatalf("Start msg: %v", err)
	}
	defer func() { _ = msgSvc.Stop(context.Background()) }()

	mc, ms := newPipeChannelPair(model.DeliveryReliableMessage, model.ProtoRawBytes, nil)
	doneMsg := make(chan struct{})
	go func() {
		defer close(doneMsg)
		msgHost.handler(context.Background(), ms)
	}()

	b := model.AcquireBuffer(len("ping-msg"))
	copy(b.Bytes(), "ping-msg")
	if err := mc.SendEnvelope(context.Background(), contract.Envelope{Proto: model.ProtoRawBytes, Payload: b}); err != nil {
		t.Fatalf("SendEnvelope: %v", err)
	}
	reply, err := mc.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope: %v", err)
	}
	if string(reply.Payload.Bytes()) != "ECHO:ping-msg" || reply.Headers["x-echo"] != "1" {
		t.Fatalf("unexpected msg reply: %q headers=%v", string(reply.Payload.Bytes()), reply.Headers)
	}
	reply.Payload.Release()
	_ = mc.Close()
	<-doneMsg
}

func TestProcessCrashRecoveryAndMaxRestarts(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "crashed.marker")
	cfg := helperProcessConfig("crash_once", marker)
	cfg.MaxRestarts = 2
	cfg.RestartBackoff = schema.Duration(30 * time.Millisecond)

	mgr, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "crash-recovery-test",
		ResolvedCmd: os.Args[0],
		Config:      cfg,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Stop(context.Background()) }()

	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	firstPID := mgr.Stats().PID

	// First ping crashes the child process.
	var ping protocol.PingResult
	if err := mgr.Call(context.Background(), protocol.MethodBridgePing, nil, &ping); err == nil {
		t.Fatal("expected first ping to fail due to child crash")
	}

	// Next ping waits through backoff/restart and succeeds on new PID!
	if err := mgr.Call(context.Background(), protocol.MethodBridgePing, nil, &ping); err != nil {
		t.Fatalf("expected second ping after restart to succeed, got %v", err)
	}
	if !ping.OK {
		t.Fatal("expected ping.OK == true after recovery")
	}
	stats := mgr.Stats()
	if stats.PID == firstPID || stats.TotalCrashes < 1 || stats.TotalStarts < 2 {
		t.Fatalf("unexpected recovery stats: firstPID=%d stats=%+v", firstPID, stats)
	}

	// Exhaust max_restarts with always-crashing process
	cfgAlways := helperProcessConfig("crash_always")
	cfgAlways.MaxRestarts = 2
	cfgAlways.RestartBackoff = schema.Duration(20 * time.Millisecond)
	mgrAlways, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "crash-always-test",
		ResolvedCmd: os.Args[0],
		Config:      cfgAlways,
	})
	if err != nil {
		t.Fatalf("NewManager always: %v", err)
	}
	defer func() { _ = mgrAlways.Stop(context.Background()) }()

	var hitLimit bool
	for i := 0; i < 6; i++ {
		err := mgrAlways.Call(context.Background(), protocol.MethodBridgePing, nil, &ping)
		if errors.Is(err, ErrMaxRestartsExceeded) {
			hitLimit = true
			break
		}
	}
	if !hitLimit {
		t.Fatalf("expected ErrMaxRestartsExceeded, stats=%+v", mgrAlways.Stats())
	}
}

func TestProcessTimeoutCancellationForceKillAndNoShellInjection(t *testing.T) {
	// 1. Timeout enforcement & bridge.cancel
	logCap := &captureHandler{}
	cfgSlow := helperProcessConfig("slow")
	cfgSlow.CallTimeout = schema.Duration(150 * time.Millisecond)
	mgrSlow, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "slow-test",
		ResolvedCmd: os.Args[0],
		Config:      cfgSlow,
		Logger:      slog.New(logCap),
	})
	if err != nil {
		t.Fatalf("NewManager slow: %v", err)
	}
	var ping protocol.PingResult
	err = mgrSlow.Call(context.Background(), protocol.MethodBridgePing, nil, &ping)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if err := mgrSlow.Stop(context.Background()); err != nil {
		t.Fatalf("Stop slow: %v", err)
	}

	// 2. Force kill fallback when child ignores bridge.shutdown
	cfgIgnore := helperProcessConfig("ignore_shutdown")
	cfgIgnore.ShutdownTimeout = schema.Duration(250 * time.Millisecond)
	mgrIgnore, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "ignore-shutdown-test",
		ResolvedCmd: os.Args[0],
		Config:      cfgIgnore,
	})
	if err != nil {
		t.Fatalf("NewManager ignore: %v", err)
	}
	if err := mgrIgnore.Start(context.Background()); err != nil {
		t.Fatalf("Start ignore: %v", err)
	}
	startStop := time.Now()
	if err := mgrIgnore.Stop(context.Background()); err != nil {
		t.Fatalf("Stop ignore: %v", err)
	}
	if elapsed := time.Since(startStop); elapsed > 2*time.Second {
		t.Fatalf("force kill shutdown took too long: %v", elapsed)
	}

	// 3. Direct exec (NEVER shell): metacharacters passed verbatim as args
	shellPayload := "; echo SHOULD_NOT_RUN && $(whoami)"
	cfgArgs := helperProcessConfig("echo_args", shellPayload)
	mgrArgs, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "no-shell-test",
		ResolvedCmd: os.Args[0],
		Config:      cfgArgs,
	})
	if err != nil {
		t.Fatalf("NewManager args: %v", err)
	}
	defer func() { _ = mgrArgs.Stop(context.Background()) }()

	var argsResp struct {
		OK   bool     `json:"ok"`
		Args []string `json:"args"`
	}
	if err := mgrArgs.Call(context.Background(), protocol.MethodBridgePing, nil, &argsResp); err != nil {
		t.Fatalf("Call echo_args: %v", err)
	}
	if len(argsResp.Args) < 2 || argsResp.Args[1] != shellPayload {
		t.Fatalf("expected literal arg %q, got %+v", shellPayload, argsResp.Args)
	}
}

func TestProcessCorruptStdoutRecovery(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "corrupt.marker")
	cfg := helperProcessConfig("corrupt_stdout", marker)
	cfg.MaxRestarts = 2
	cfg.RestartBackoff = schema.Duration(30 * time.Millisecond)

	mgr, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "corrupt-stdout-test",
		ResolvedCmd: os.Args[0],
		Config:      cfg,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Stop(context.Background()) }()

	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	firstPID := mgr.Stats().PID

	// First ping causes child to write an oversized garbage stdout header and sleep holding stderr open.
	var ping protocol.PingResult
	if err := mgr.Call(context.Background(), protocol.MethodBridgePing, nil, &ping); err == nil {
		t.Fatal("expected first ping to fail on corrupted stdout frame")
	}

	// Host must have killed the stuck child and restarted a fresh process (no livelock!).
	callCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Call(callCtx, protocol.MethodBridgePing, nil, &ping); err != nil {
		t.Fatalf("expected recovery ping after corrupt stdout to succeed, got %v", err)
	}
	if !ping.OK {
		t.Fatal("expected ping.OK == true after corrupt stdout recovery")
	}
	stats := mgr.Stats()
	if stats.PID == firstPID || stats.TotalCrashes < 1 || stats.TotalStarts < 2 {
		t.Fatalf("unexpected recovery stats: firstPID=%d stats=%+v", firstPID, stats)
	}
}

func TestProcessEnvScrubbing(t *testing.T) {
	t.Setenv("CWM_PARAM_DB_PASSWORD", "top-secret-param")
	t.Setenv("cwm_param_lowercase", "also-secret-param")
	t.Setenv("HOST_API_TOKEN", "leaked-token")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leaked-secret")
	t.Setenv("SAFE_CWM_BRIDGE_TEST_VAR", "safe-value")

	cfg := helperProcessConfig("dump_env")
	cfg.Env["EXPLICIT_BRIDGE_TOKEN"] = "explicit-allowed"
	cfg.Env["SAFE_CWM_BRIDGE_TEST_VAR"] = "overridden-safe"

	mgr, err := NewManager(ManagerOptions{
		Slot:        "codec",
		PluginType:  TypeCodec,
		InstanceID:  "env-scrub-test",
		ResolvedCmd: os.Args[0],
		Config:      cfg,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Stop(context.Background()) }()

	var resp struct {
		OK  bool              `json:"ok"`
		Env map[string]string `json:"env"`
	}
	if err := mgr.Call(context.Background(), protocol.MethodBridgePing, nil, &resp); err != nil {
		t.Fatalf("Call dump_env: %v", err)
	}
	for _, forbidden := range []string{"CWM_PARAM_DB_PASSWORD", "cwm_param_lowercase", "HOST_API_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		if v, exists := resp.Env[forbidden]; exists {
			t.Fatalf("sensitive parent env %q leaked to subprocess (value=%q)", forbidden, v)
		}
	}
	if resp.Env["EXPLICIT_BRIDGE_TOKEN"] != "explicit-allowed" {
		t.Fatalf("expected explicit cfg.Env to be passed, got %q", resp.Env["EXPLICIT_BRIDGE_TOKEN"])
	}
	if resp.Env["SAFE_CWM_BRIDGE_TEST_VAR"] != "overridden-safe" {
		t.Fatalf("expected overridden safe env var, got %q", resp.Env["SAFE_CWM_BRIDGE_TEST_VAR"])
	}
}

func TestProcessCodecDecoratorStopRespectsDeadlineAndWatcher(t *testing.T) {
	// 1. Direct Stop(ctx) on CodecPlugin with bound NetworkHost honors ctx deadline
	//    instead of blocking inside watcher's context.Background() Stop.
	host := &fakeNetworkHost{}
	cp := NewCodec()
	cfg := NewCodecConfig()
	cfg.ProcessConfig = helperProcessConfig("ignore_shutdown")
	cfg.ShutdownTimeout = schema.Duration(10 * time.Second)
	if err := cp.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "codec-stop-dl"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	cp.BindNetworkHost(host)
	if err := cp.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := cp.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Stop(shortCtx) ignored caller deadline and took %v", elapsed)
	}

	// 2. Closing EventBus without calling Stop automatically cleans up DecoratorPlugin subprocess.
	host2 := &fakeNetworkHost{}
	dp := NewDecorator()
	dcfg := NewDecoratorConfig()
	dcfg.ProcessConfig = helperProcessConfig("decorator")
	if err := dp.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "dec-bus-close"}, dcfg); err != nil {
		t.Fatalf("Provision decorator: %v", err)
	}
	dp.BindNetworkHost(host2)
	if err := dp.Start(context.Background()); err != nil {
		t.Fatalf("Start decorator: %v", err)
	}
	if !dp.Manager().Stats().Running {
		t.Fatal("expected decorator process running after Start")
	}
	host2.CloseEvents()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !dp.Manager().Stats().Running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if dp.Manager().Stats().Running {
		t.Fatal("expected EventBus close watcher to stop decorator subprocess")
	}
	_ = dp.Stop(context.Background())
}
