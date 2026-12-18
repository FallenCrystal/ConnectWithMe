package wasm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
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
	"github.com/tetratelabs/wazero"
)

var (
	compiledGuestOnce sync.Once
	compiledGuestDir  string
	compiledGuestPath string
	compiledGuestErr  error
	testCompileCache  wazero.CompilationCache
)

func TestMain(m *testing.M) {
	testCompileCache = wazero.NewCompilationCache()
	code := m.Run()
	_ = testCompileCache.Close(context.Background())
	if compiledGuestDir != "" {
		_ = os.RemoveAll(compiledGuestDir)
	}
	os.Exit(code)
}

// compileTestGuest builds the self-contained Go WASI reactor test guest once using only the standard Go toolchain.
func compileTestGuest(t *testing.T) string {
	t.Helper()
	compiledGuestOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cwm-wasm-guest-*")
		if err != nil {
			compiledGuestErr = err
			return
		}
		compiledGuestDir = dir
		outPath := filepath.Join(dir, "guest.wasm")
		cmd := exec.Command("go", "build", "-ldflags=-s -w", "-buildmode=c-shared", "-o", outPath, "./testdata/guest")
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			compiledGuestErr = fmt.Errorf("build wasip1 guest: %w\n%s", err, string(out))
			return
		}
		compiledGuestPath = outPath
	})
	if compiledGuestErr != nil {
		t.Fatalf("compileTestGuest: %v", compiledGuestErr)
	}
	return compiledGuestPath
}

// --- Test Harness Fakes ---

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

func (h *captureHandler) hasLevelAndSubstr(lvl slog.Level, substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		if r.Level == lvl && strings.Contains(r.Msg, substr) {
			return true
		}
	}
	return false
}

type pipeChannel struct {
	id        model.ChannelID
	spec      contract.ChannelOpenSpec
	peer      model.PeerIdentity
	pr        *io.PipeReader
	pw        *io.PipeWriter
	inEnv     chan contract.Envelope
	outEnv    chan contract.Envelope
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
		TargetNode:   "n_wasm_peer",
		ServiceID:    "wasm-svc",
		Delivery:     delivery,
		PayloadProto: proto,
		Metadata:     meta,
	}
	peer := model.PeerIdentity{NodeID: "n_wasm_peer", DisplayName: "WasmPeer"}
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
	h.mu.Unlock()
	return func() {}, nil
}

func (h *fakeNetworkHost) EngineAttachment(key string, create func() any) any {
	if key == compilationCacheAttachKey && testCompileCache != nil {
		return testCompileCache
	}
	if create != nil {
		return create()
	}
	return nil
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

// --- Minimal Self-Contained Raw WebAssembly Binary Builders (Zero External Tools) ---

func appendULEB128(b []byte, v uint32) []byte {
	for {
		c := byte(v & 0x7F)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		b = append(b, c)
		if v == 0 {
			break
		}
	}
	return b
}

func appendSLEB128(b []byte, v int64) []byte {
	for {
		c := byte(v & 0x7F)
		v >>= 7
		done := (v == 0 && (c&0x40) == 0) || (v == -1 && (c&0x40) != 0)
		if !done {
			c |= 0x80
		}
		b = append(b, c)
		if done {
			break
		}
	}
	return b
}

func appendSection(mod []byte, id byte, content []byte) []byte {
	mod = append(mod, id)
	mod = appendULEB128(mod, uint32(len(content)))
	return append(mod, content...)
}

func appendName(b []byte, s string) []byte {
	b = appendULEB128(b, uint32(len(s)))
	return append(b, s...)
}

// buildMinimalWasmModule constructs a valid minimal WebAssembly binary exporting:
//   - memory (initialPages)
//   - cwm_alloc(i32) -> i32 (returns 1024)
//   - cwm_free(i32, i32) (no-op)
//   - cwm_call(req_ptr i32, req_len i32) -> i64 (custom body instructions)
//
// dataSegments maps memory offset -> literal bytes (e.g. pre-encoded JSON responses).
func buildMinimalWasmModule(initialPages uint32, callBody []byte, dataSegments map[uint32][]byte) []byte {
	return buildCustomWasmModule(
		initialPages,
		[]byte{0x60, 1, 0x7F, 1, 0x7F},       // cwm_alloc: (i32) -> (i32)
		[]byte{0x60, 2, 0x7F, 0x7F, 0},       // cwm_free:  (i32, i32) -> ()
		[]byte{0x60, 2, 0x7F, 0x7F, 1, 0x7E}, // cwm_call:  (i32, i32) -> (i64)
		nil,
		callBody,
		dataSegments,
	)
}

func buildCustomWasmModule(
	initialPages uint32,
	allocType, freeType, callType []byte,
	freeBody, callBody []byte,
	dataSegments map[uint32][]byte,
) []byte {
	mod := []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}

	var typeSec []byte
	typeSec = appendULEB128(typeSec, 3)
	typeSec = append(typeSec, allocType...)
	typeSec = append(typeSec, freeType...)
	typeSec = append(typeSec, callType...)
	mod = appendSection(mod, 1, typeSec)

	var funcSec []byte
	funcSec = appendULEB128(funcSec, 3)
	funcSec = append(funcSec, 0, 1, 2)
	mod = appendSection(mod, 3, funcSec)

	var memSec []byte
	memSec = appendULEB128(memSec, 1)
	memSec = append(memSec, 0x00)
	memSec = appendULEB128(memSec, initialPages)
	mod = appendSection(mod, 5, memSec)

	var globSec []byte
	globSec = appendULEB128(globSec, 1)
	globSec = append(globSec, 0x7F, 0x01, 0x41, 0x00, 0x0B) // i32 mut = 0
	mod = appendSection(mod, 6, globSec)

	var expSec []byte
	expSec = appendULEB128(expSec, 4)
	expSec = appendName(expSec, "memory")
	expSec = append(expSec, 0x02, 0)
	expSec = appendName(expSec, "cwm_alloc")
	expSec = append(expSec, 0x00, 0)
	expSec = appendName(expSec, "cwm_free")
	expSec = append(expSec, 0x00, 1)
	expSec = appendName(expSec, "cwm_call")
	expSec = append(expSec, 0x00, 2)
	mod = appendSection(mod, 7, expSec)

	encodeFunc := func(body []byte) []byte {
		var f []byte
		f = append(f, 0x00)
		f = append(f, body...)
		f = append(f, 0x0B)
		var out []byte
		out = appendULEB128(out, uint32(len(f)))
		return append(out, f...)
	}
	var allocBody []byte
	allocBody = append(allocBody, 0x41)
	allocBody = appendSLEB128(allocBody, 1024)

	var codeSec []byte
	codeSec = appendULEB128(codeSec, 3)
	codeSec = append(codeSec, encodeFunc(allocBody)...)
	codeSec = append(codeSec, encodeFunc(freeBody)...)
	codeSec = append(codeSec, encodeFunc(callBody)...)
	mod = appendSection(mod, 10, codeSec)

	if len(dataSegments) > 0 {
		var dataSec []byte
		dataSec = appendULEB128(dataSec, uint32(len(dataSegments)))
		for off, payload := range dataSegments {
			dataSec = append(dataSec, 0x00)
			dataSec = append(dataSec, 0x41)
			dataSec = appendSLEB128(dataSec, int64(off))
			dataSec = append(dataSec, 0x0B)
			dataSec = appendULEB128(dataSec, uint32(len(payload)))
			dataSec = append(dataSec, payload...)
		}
		mod = appendSection(mod, 11, dataSec)
	}
	return mod
}

// --- Tests ---

func TestWasmSchemaRegistrationAndFilePathTracking(t *testing.T) {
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
	if _, err := schema.CompileAndValidateDraft202012(bundle.Strict); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(strict): %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Editor); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(editor): %v", err)
	}
	if _, err := schema.CompileAndValidateDraft202012(bundle.Template); err != nil {
		t.Fatalf("CompileAndValidateDraft202012(template): %v", err)
	}

	pluginDoc, err := schema.GeneratePluginSchema(schema.PluginSchemaInput{
		Type:         TypeCodec,
		Category:     string(contract.CategoryCodec),
		ConfigSample: NewCodecConfig(),
	})
	if err != nil {
		t.Fatalf("GeneratePluginSchema: %v", err)
	}
	if !bytes.Contains(pluginDoc, []byte(`"cwm-file-path"`)) || !bytes.Contains(pluginDoc, []byte(`"memory_limit_pages"`)) {
		t.Fatalf("unexpected codec.wasm schema:\n%s", string(pluginDoc))
	}
}

func TestCodecWasmAndHostLogging(t *testing.T) {
	wasmPath := compileTestGuest(t)
	logCap := &captureHandler{}
	logger := slog.New(logCap)

	// 1. Stream XOR round-trip + host cwm_log verification across all 4 levels
	p := NewCodec()
	cfg := NewCodecConfig()
	cfg.WasmFile = schema.FilePath(wasmPath)
	cfg.MemoryLimitPages = 512
	if err := p.Provision(contract.ProvisionContext{
		NetworkID:  "default",
		InstanceID: "codec-wasm-1",
		Logger:     logger,
	}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.Engine().SetCompilationCache(testCompileCache)
	defer func() {
		if err := p.Stop(context.Background()); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	a, b := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, nil)
	wa, err := p.WrapChannel(context.Background(), a, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel A: %v", err)
	}
	wb, err := p.WrapChannel(context.Background(), b, contract.CodecSideProvider)
	if err != nil {
		t.Fatalf("WrapChannel B: %v", err)
	}

	sa, _ := wa.AsStream()
	sb, _ := wb.AsStream()
	const payload = "Hello WebAssembly wazero Codec!"
	go func() {
		_, _ = sa.Write([]byte(payload))
		_ = sa.CloseWrite()
	}()
	got, err := io.ReadAll(sb)
	if err != nil {
		t.Fatalf("ReadAll B: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("round-trip mismatch: got %q, want %q", string(got), payload)
	}
	_ = wa.Close()
	_ = wb.Close()

	// Verify host import cwm_log mapped all 4 log levels to slog
	if !logCap.hasLevelAndSubstr(slog.LevelDebug, "wasm guest debug init") {
		t.Fatal("missing debug cwm_log entry")
	}
	if !logCap.hasLevelAndSubstr(slog.LevelInfo, "wasm guest info initialized") {
		t.Fatal("missing info cwm_log entry")
	}
	if !logCap.hasLevelAndSubstr(slog.LevelWarn, "wasm guest warn sample") {
		t.Fatal("missing warn cwm_log entry")
	}
	if !logCap.hasLevelAndSubstr(slog.LevelError, "wasm guest error sample") {
		t.Fatal("missing error cwm_log entry")
	}

	// 2. Message split mode & reset propagation
	pSplit := NewCodec()
	cfgSplit := NewCodecConfig()
	cfgSplit.WasmFile = schema.FilePath(wasmPath)
	cfgSplit.MemoryLimitPages = 512
	cfgSplit.RequiredDelivery = model.DeliveryReliableMessage
	cfgSplit.InternalProto = "codec/wasm-split-v1"
	cfgSplit.ConfigJSON = map[string]any{"mode": "split"}
	if err := pSplit.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "codec-wasm-split", Logger: logger}, cfgSplit); err != nil {
		t.Fatalf("Provision split: %v", err)
	}
	pSplit.Engine().SetCompilationCache(testCompileCache)
	defer func() { _ = pSplit.Stop(context.Background()) }()

	ma, mb := newPipeChannelPair(model.DeliveryReliableMessage, "codec/wasm-split-v1", nil)
	wma, err := pSplit.WrapChannel(context.Background(), ma, contract.CodecSideConsumer)
	if err != nil {
		t.Fatalf("WrapChannel split: %v", err)
	}
	buf := model.AcquireBuffer(len("one|two"))
	copy(buf.Bytes(), "one|two")
	if err := wma.SendEnvelope(context.Background(), contract.Envelope{Payload: buf}); err != nil {
		t.Fatalf("SendEnvelope: %v", err)
	}
	e1, err := mb.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope 1: %v", err)
	}
	if string(e1.Payload.Bytes()) != "ONE" || e1.Headers["wasm"] != "split" {
		t.Fatalf("unexpected frame 1: %q headers=%v", string(e1.Payload.Bytes()), e1.Headers)
	}
	e1.Payload.Release()

	e2, err := mb.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope 2: %v", err)
	}
	if string(e2.Payload.Bytes()) != "TWO" {
		t.Fatalf("unexpected frame 2: %q", string(e2.Payload.Bytes()))
	}
	e2.Payload.Release()

	resetBuf := model.AcquireBuffer(len("TRIGGER_RESET"))
	copy(resetBuf.Bytes(), "TRIGGER_RESET")
	if err := wma.SendEnvelope(context.Background(), contract.Envelope{Payload: resetBuf}); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge on reset_code=3, got %v", err)
	}
}

func TestDecoratorWasmInspectPreambleAndTrust(t *testing.T) {
	wasmPath := compileTestGuest(t)

	p := NewDecorator()
	cfg := NewDecoratorConfig()
	cfg.WasmFile = schema.FilePath(wasmPath)
	cfg.MemoryLimitPages = 512
	cfg.Direction = "inbound"
	cfg.TrustedCIDRs = schema.CIDRList{schema.CIDR(netip.MustParsePrefix("127.0.0.0/8"))}
	cfg.UntrustedAction = "reject"
	cfg.PeekBytes = 5
	cfg.PeekExact = true
	if err := p.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "dec-wasm-1"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	p.Engine().SetCompilationCache(testCompileCache)
	defer func() { _ = p.Stop(context.Background()) }()

	// 1. Denied remote IP
	deniedMeta := model.NewLinkMeta(
		model.DirectionInbound, "inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.8:2222"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	if _, err := p.Decorate(context.Background(), &fakeRawLink{
		meta:   deniedMeta,
		stream: &fakeRawStream{r: bytes.NewBufferString("12345"), w: &bytes.Buffer{}},
	}); err == nil || !strings.Contains(err.Error(), "blocked by wasm decorator") {
		t.Fatalf("expected deny error, got %v", err)
	}

	// 2. Trusted hop with preamble strip + prepend + write + verified observation + claim prefixing
	trustedMeta := model.NewLinkMeta(
		model.DirectionInbound, "inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:60000", Transport: "tcp"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	rs := &fakeRawStream{r: bytes.NewBufferString("WASM:BODY"), w: &bytes.Buffer{}}
	outLink, err := p.Decorate(context.Background(), &fakeRawLink{meta: trustedMeta, stream: rs})
	if err != nil {
		t.Fatalf("Decorate trusted: %v", err)
	}
	if trustedMeta.EffectiveRemote().Value != "203.0.113.55:9999" {
		t.Fatalf("unexpected EffectiveRemote: %+v", trustedMeta.EffectiveRemote())
	}
	if rs.w.String() != "WASM-ACK" {
		t.Fatalf("expected WritePreamble WASM-ACK, got %q", rs.w.String())
	}
	body, err := io.ReadAll(outLink.Stream())
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(body) != "WASM-PRE:BODY" {
		t.Fatalf("expected WASM-PRE:BODY, got %q", string(body))
	}
	if v, ok := trustedMeta.Claim("decorator.wasm.checked"); !ok || v != "wasm-ok" {
		t.Fatalf("expected prefixed claim wasm-ok, got ok=%v v=%v", ok, v)
	}
	if _, ok := trustedMeta.Claim("decorator.wasm.private_key"); ok {
		t.Fatal("sensitive claim key should have been dropped")
	}

	// 3. Untrusted hop attempting Verified observation -> ErrUntrustedProxySource
	pU := NewDecorator()
	cfgU := NewDecoratorConfig()
	cfgU.WasmFile = schema.FilePath(wasmPath)
	cfgU.MemoryLimitPages = 512
	cfgU.TrustedCIDRs = schema.CIDRList{schema.CIDR(netip.MustParsePrefix("127.0.0.0/8"))}
	cfgU.UntrustedAction = "reject"
	cfgU.ConfigJSON = map[string]any{"mode": "untrusted_obs"}
	if err := pU.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "dec-wasm-untrusted"}, cfgU); err != nil {
		t.Fatalf("Provision untrusted: %v", err)
	}
	pU.Engine().SetCompilationCache(testCompileCache)
	defer func() { _ = pU.Stop(context.Background()) }()

	untrustedMeta := model.NewLinkMeta(
		model.DirectionInbound, "inb",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:9000"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.99:4444"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream},
	)
	if _, err := pU.Decorate(context.Background(), &fakeRawLink{meta: untrustedMeta}); !errors.Is(err, contract.ErrUntrustedProxySource) {
		t.Fatalf("expected ErrUntrustedProxySource, got %v", err)
	}
}

func TestServiceWasmEchoPullAndConcurrentChannels(t *testing.T) {
	wasmPath := compileTestGuest(t)

	// 1. Concurrent stream echo channels under -race
	svc := NewService()
	cfg := NewServiceConfig()
	cfg.WasmFile = schema.FilePath(wasmPath)
	cfg.MemoryLimitPages = 512
	cfg.ServiceID = "wasm-echo"
	cfg.ConfigJSON = map[string]any{"prefix": "WSVC:"}
	if err := svc.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "svc-wasm-1"}, cfg); err != nil {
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
			cc, sc := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, nil)
			go host.handler(context.Background(), sc)

			stream, _ := cc.AsStream()
			msg := fmt.Sprintf("wasm-msg-%d", idx)
			go func() {
				_, _ = stream.Write([]byte(msg))
				_ = stream.CloseWrite()
			}()
			got, err := io.ReadAll(stream)
			if err != nil {
				t.Errorf("ReadAll %d: %v", idx, err)
				return
			}
			if string(got) != "WSVC:"+msg {
				t.Errorf("client %d: got %q, want %q", idx, string(got), "WSVC:"+msg)
			}
		}(i)
	}
	wg.Wait()

	// Reject channel test
	rc, rs := newPipeChannelPair(model.DeliveryReliableOrdered, model.ProtoRawBytes, map[string]string{"reject": "yes"})
	host.handler(context.Background(), rs)
	if rs.resetCode.Load() != 5 {
		t.Fatalf("expected reset code 5 on rejected channel, got %d", rs.resetCode.Load())
	}
	_ = rc.Close()

	// 2. Pull-read streaming mode
	pullSvc := NewService()
	pullCfg := NewServiceConfig()
	pullCfg.WasmFile = schema.FilePath(wasmPath)
	pullCfg.MemoryLimitPages = 512
	pullCfg.ServiceID = "wasm-pull"
	pullCfg.ConfigJSON = map[string]any{"mode": "pull"}
	if err := pullSvc.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "svc-wasm-pull"}, pullCfg); err != nil {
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
	if string(pullGot) != "WINIT:W1:W2" {
		t.Fatalf("pull mismatch: got %q, want %q", string(pullGot), "WINIT:W1:W2")
	}

	// 3. Message mode (reliable_message)
	msgSvc := NewService()
	msgCfg := NewServiceConfig()
	msgCfg.WasmFile = schema.FilePath(wasmPath)
	msgCfg.MemoryLimitPages = 512
	msgCfg.ServiceID = "wasm-msg"
	msgCfg.Delivery = model.DeliveryReliableMessage
	if err := msgSvc.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "svc-wasm-msg"}, msgCfg); err != nil {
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
	b := model.AcquireBuffer(len("hello-wasm-msg"))
	copy(b.Bytes(), "hello-wasm-msg")
	if err := mc.SendEnvelope(context.Background(), contract.Envelope{Proto: model.ProtoRawBytes, Payload: b}); err != nil {
		t.Fatalf("SendEnvelope: %v", err)
	}
	reply, err := mc.RecvEnvelope(context.Background())
	if err != nil {
		t.Fatalf("RecvEnvelope: %v", err)
	}
	if string(reply.Payload.Bytes()) != "WECHO:hello-wasm-msg" || reply.Headers["x-wasm"] != "1" {
		t.Fatalf("unexpected wasm msg reply: %q headers=%v", string(reply.Payload.Bytes()), reply.Headers)
	}
	reply.Payload.Release()
	_ = mc.Close()
	<-doneMsg
}

func TestWasmMemoryLimitEnforcement(t *testing.T) {
	// 1. Module declaring initial memory > memory_limit_pages fails instantiation immediately.
	oversizedInitWasm := buildMinimalWasmModule(4, []byte{0x42, 0x00}, nil)
	cfg1 := defaultWASMConfig()
	cfg1.WasmFile = "mem-init.wasm"
	cfg1.MemoryLimitPages = 2
	eng1, err := NewEngine(EngineOptions{
		Slot:       "codec",
		PluginType: TypeCodec,
		InstanceID: "mem-limit-init",
		WasmPath:   "mem-init.wasm",
		WasmBytes:  oversizedInitWasm,
		Config:     cfg1,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer func() { _ = eng1.Stop(context.Background()) }()
	if err := eng1.Start(context.Background()); err == nil {
		t.Fatal("expected instantiation error when module initial pages (4) > memory_limit_pages (2)")
	}

	// 2. Module with min=1 page loaded with memory_limit_pages=2 attempts memory.grow(4) during call #2:
	//    memory.grow returns -1 (blocked by wazero memory limit), and the guest traps on unreachable.
	initResp := []byte(`{"v":1,"id":1,"result":{"protocol_version":1,"plugin_name":"memgrow-guest"}}`)
	initPacked := (uint64(4096) << 32) | uint64(len(initResp))

	// Body of cwm_call:
	//   global.get 0; i32.eqz; if (result i64) { global.set 0 = 1; return initPacked }
	//   else { memory.grow(4); i32.const -1; i32.eq; if { unreachable }; return 0 }
	var body []byte
	body = append(body, 0x23, 0x00) // global.get 0
	body = append(body, 0x45)       // i32.eqz
	body = append(body, 0x04, 0x7E) // if (result i64)
	body = append(body, 0x41, 0x01) //   i32.const 1
	body = append(body, 0x24, 0x00) //   global.set 0
	body = append(body, 0x42)       //   i64.const initPacked
	body = appendSLEB128(body, int64(initPacked))
	body = append(body, 0x05)       // else
	body = append(body, 0x41, 0x04) //   i32.const 4 (grow by 4 pages -> 5 > limit 2)
	body = append(body, 0x40, 0x00) //   memory.grow 0
	body = append(body, 0x41, 0x7F) //   i32.const -1
	body = append(body, 0x46)       //   i32.eq
	body = append(body, 0x04, 0x40) //   if (void)
	body = append(body, 0x00)       //     unreachable (proves memory.grow was rejected!)
	body = append(body, 0x0B)       //   end
	body = append(body, 0x42, 0x00) //   i64.const 0 (would only be reached if grow succeeded)
	body = append(body, 0x0B)       // end

	growWasm := buildMinimalWasmModule(1, body, map[uint32][]byte{4096: initResp})
	cfg2 := defaultWASMConfig()
	cfg2.WasmFile = "mem-grow.wasm"
	cfg2.MemoryLimitPages = 2
	eng2, err := NewEngine(EngineOptions{
		Slot:       "codec",
		PluginType: TypeCodec,
		InstanceID: "mem-limit-grow",
		WasmPath:   "mem-grow.wasm",
		WasmBytes:  growWasm,
		Config:     cfg2,
	})
	if err != nil {
		t.Fatalf("NewEngine grow: %v", err)
	}
	defer func() { _ = eng2.Stop(context.Background()) }()

	if err := eng2.Start(context.Background()); err != nil {
		t.Fatalf("Start grow module: %v", err)
	}
	var ping protocol.PingResult
	err = eng2.Call(context.Background(), protocol.MethodBridgePing, nil, &ping)
	if err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("expected unreachable trap proving memory.grow(4) was denied by memory_limit_pages=2, got %v", err)
	}
}

func TestWasmCancellationTimeoutAndRecovery(t *testing.T) {
	// Build a minimal WASM guest where:
	// - global 0 == 0 (bridge.init): returns valid InitResult JSON at offset 4096 (using id from request?
	//   Wait: id increments on each engine call, so we test timeout on infinite loop & clean cancel!)
	initResp := []byte(`{"v":1,"id":1,"result":{"protocol_version":1,"plugin_name":"loop-guest"}}`)
	initPacked := (uint64(4096) << 32) | uint64(len(initResp))

	// Body of cwm_call:
	//   if global 0 == 0: global 0 = 1; return initPacked
	//   else: infinite loop (loop (br 0))
	var body []byte
	body = append(body, 0x23, 0x00) // global.get 0
	body = append(body, 0x45)       // i32.eqz
	body = append(body, 0x04, 0x7E) // if (result i64)
	body = append(body, 0x41, 0x01) //   i32.const 1
	body = append(body, 0x24, 0x00) //   global.set 0
	body = append(body, 0x42)       //   i64.const initPacked
	body = appendSLEB128(body, int64(initPacked))
	body = append(body, 0x05)       // else
	body = append(body, 0x03, 0x40) //   loop (void)
	body = append(body, 0x0C, 0x00) //     br 0
	body = append(body, 0x0B)       //   end
	body = append(body, 0x42, 0x00) //   i64.const 0
	body = append(body, 0x0B)       // end

	loopWasm := buildMinimalWasmModule(1, body, map[uint32][]byte{4096: initResp})

	// 1. Timeout enforcement via call_timeout
	cfg := defaultWASMConfig()
	cfg.WasmFile = "loop.wasm"
	cfg.MemoryLimitPages = 2
	cfg.CallTimeout = schema.Duration(100 * time.Millisecond)

	eng, err := NewEngine(EngineOptions{
		Slot:       "codec",
		PluginType: TypeCodec,
		InstanceID: "loop-timeout",
		WasmPath:   "loop.wasm",
		WasmBytes:  loopWasm,
		Config:     cfg,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start loop module: %v", err)
	}

	start := time.Now()
	var ping protocol.PingResult
	err = eng.Call(context.Background(), protocol.MethodBridgePing, nil, &ping)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on infinite loop, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("infinite loop cancellation took too long: %v", elapsed)
	}

	// 2. Explicit context cancellation
	eng2, err := NewEngine(EngineOptions{
		Slot:       "codec",
		PluginType: TypeCodec,
		InstanceID: "loop-cancel",
		WasmPath:   "loop.wasm",
		WasmBytes:  loopWasm,
		Config:     defaultWASMConfig(),
	})
	if err != nil {
		t.Fatalf("NewEngine 2: %v", err)
	}
	defer func() { _ = eng2.Stop(context.Background()) }()

	if err := eng2.Start(context.Background()); err != nil {
		t.Fatalf("Start loop module 2: %v", err)
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()
	err = eng2.Call(cancelCtx, protocol.MethodBridgePing, nil, &ping)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// 3. Recovery on a fresh guest instance after a timed-out call
	wasmPath := compileTestGuest(t)
	wasmBytes, err := os.ReadFile(wasmPath)
	if err != nil {
		t.Fatalf("read guest.wasm: %v", err)
	}
	recCfg := defaultWASMConfig()
	recCfg.WasmFile = schema.FilePath(wasmPath)
	recCfg.MemoryLimitPages = 512
	recCfg.CallTimeout = schema.Duration(200 * time.Millisecond)
	eng3, err := NewEngine(EngineOptions{
		Slot:             "codec",
		PluginType:       TypeCodec,
		InstanceID:       "recover-after-timeout",
		WasmPath:         wasmPath,
		WasmBytes:        wasmBytes,
		Config:           recCfg,
		CompilationCache: testCompileCache,
	})
	if err != nil {
		t.Fatalf("NewEngine 3: %v", err)
	}
	defer func() { _ = eng3.Stop(context.Background()) }()

	if err := eng3.Start(context.Background()); err != nil {
		t.Fatalf("Start recovery engine: %v", err)
	}
	// Hang call triggers CallTimeout and taints instance
	err = eng3.Call(context.Background(), protocol.MethodBridgePing, map[string]any{"hang": true}, &ping)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on hang ping, got %v", err)
	}
	// Next healthy call transparently instantiates a fresh module and succeeds
	ping = protocol.PingResult{}
	if err := eng3.Call(context.Background(), protocol.MethodBridgePing, nil, &ping); err != nil {
		t.Fatalf("expected post-timeout recovery ping to succeed, got %v", err)
	}
	if !ping.OK {
		t.Fatal("expected ping.OK == true after recovery")
	}
}

func TestWasmInvalidABITypeRejection(t *testing.T) {
	validAlloc := []byte{0x60, 1, 0x7F, 1, 0x7F}       // (i32)->(i32)
	validFree := []byte{0x60, 2, 0x7F, 0x7F, 0}        // (i32,i32)->()
	validCall := []byte{0x60, 2, 0x7F, 0x7F, 1, 0x7E}  // (i32,i32)->(i64)
	callBodyI64 := []byte{0x42, 0x00}                  // i64.const 0
	callBodyI32 := []byte{0x41, 0x00}                  // i32.const 0

	cases := []struct {
		name      string
		allocType []byte
		freeType  []byte
		callType  []byte
		freeBody  []byte
		callBody  []byte
	}{
		{
			name:      "alloc_wrong_param_i64",
			allocType: []byte{0x60, 1, 0x7E, 1, 0x7F}, // (i64)->(i32)
			freeType:  validFree,
			callType:  validCall,
			callBody:  callBodyI64,
		},
		{
			name:      "free_unexpected_result",
			allocType: validAlloc,
			freeType:  []byte{0x60, 1, 0x7F, 1, 0x7F}, // (i32)->(i32)
			callType:  validCall,
			freeBody:  []byte{0x41, 0x00},
			callBody:  callBodyI64,
		},
		{
			name:      "free_wrong_param_i64",
			allocType: validAlloc,
			freeType:  []byte{0x60, 2, 0x7F, 0x7E, 0}, // (i32,i64)->()
			callType:  validCall,
			callBody:  callBodyI64,
		},
		{
			name:      "call_wrong_result_i32",
			allocType: validAlloc,
			freeType:  validFree,
			callType:  []byte{0x60, 2, 0x7F, 0x7F, 1, 0x7F}, // (i32,i32)->(i32)
			callBody:  callBodyI32,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildCustomWasmModule(1, tc.allocType, tc.freeType, tc.callType, tc.freeBody, tc.callBody, nil)
			cfg := defaultWASMConfig()
			cfg.WasmFile = schema.FilePath(tc.name + ".wasm")
			eng, err := NewEngine(EngineOptions{
				Slot:       "codec",
				PluginType: TypeCodec,
				InstanceID: tc.name,
				WasmPath:   tc.name + ".wasm",
				WasmBytes:  raw,
				Config:     cfg,
			})
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			defer func() { _ = eng.Stop(context.Background()) }()
			if err := eng.Start(context.Background()); err == nil {
				t.Fatalf("expected ABI signature validation error for %s", tc.name)
			}
		})
	}
}

func TestWasmFreeTrapTaintsInstance(t *testing.T) {
	// cwm_call returns initResp on call #1 (sets global 0 = 1) and pingResp on call #2 (sets global 0 = 2).
	// cwm_free traps (unreachable) when global 0 == 2, proving a trapping cwm_free invalidates the instance.
	initResp := []byte(`{"v":1,"id":1,"result":{"protocol_version":1,"plugin_name":"free-trap-guest"}}`)
	pingResp := []byte(`{"v":1,"id":2,"result":{"ok":true}}`)
	initPacked := (uint64(4096) << 32) | uint64(len(initResp))
	pingPacked := (uint64(8192) << 32) | uint64(len(pingResp))

	// freeBody: if global 0 == 2 { unreachable }
	var freeBody []byte
	freeBody = append(freeBody, 0x23, 0x00) // global.get 0
	freeBody = append(freeBody, 0x41, 0x02) // i32.const 2
	freeBody = append(freeBody, 0x46)       // i32.eq
	freeBody = append(freeBody, 0x04, 0x40) // if (void)
	freeBody = append(freeBody, 0x00)       //   unreachable
	freeBody = append(freeBody, 0x0B)       // end

	// callBody: if global 0 == 0 { global 0 = 1; return initPacked } else { global 0 = 2; return pingPacked }
	var callBody []byte
	callBody = append(callBody, 0x23, 0x00) // global.get 0
	callBody = append(callBody, 0x45)       // i32.eqz
	callBody = append(callBody, 0x04, 0x7E) // if (result i64)
	callBody = append(callBody, 0x41, 0x01) //   i32.const 1
	callBody = append(callBody, 0x24, 0x00) //   global.set 0
	callBody = append(callBody, 0x42)
	callBody = appendSLEB128(callBody, int64(initPacked))
	callBody = append(callBody, 0x05)       // else
	callBody = append(callBody, 0x41, 0x02) //   i32.const 2
	callBody = append(callBody, 0x24, 0x00) //   global.set 0
	callBody = append(callBody, 0x42)
	callBody = appendSLEB128(callBody, int64(pingPacked))
	callBody = append(callBody, 0x0B) // end

	raw := buildCustomWasmModule(
		1,
		[]byte{0x60, 1, 0x7F, 1, 0x7F},
		[]byte{0x60, 2, 0x7F, 0x7F, 0},
		[]byte{0x60, 2, 0x7F, 0x7F, 1, 0x7E},
		freeBody,
		callBody,
		map[uint32][]byte{4096: initResp, 8192: pingResp},
	)

	cfg := defaultWASMConfig()
	cfg.WasmFile = "free-trap.wasm"
	eng, err := NewEngine(EngineOptions{
		Slot:       "codec",
		PluginType: TypeCodec,
		InstanceID: "free-trap-test",
		WasmPath:   "free-trap.wasm",
		WasmBytes:  raw,
		Config:     cfg,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	if err := eng.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	var ping protocol.PingResult
	err = eng.Call(context.Background(), protocol.MethodBridgePing, nil, &ping)
	if err == nil || !strings.Contains(err.Error(), "cwm_free") {
		t.Fatalf("expected cwm_free trap error, got %v", err)
	}
	// Verify instance was invalidated and closed immediately after cwm_free trap.
	eng.sem <- struct{}{}
	taintedCleared := eng.inst == nil
	<-eng.sem
	if !taintedCleared {
		t.Fatal("expected tainted WASM instance to be invalidated after cwm_free trap")
	}
}

func TestWasmConcurrentStopAndWatcherBehavior(t *testing.T) {
	wasmPath := compileTestGuest(t)
	host := &fakeNetworkHost{}

	cp := NewCodec()
	cfg := NewCodecConfig()
	cfg.WasmFile = schema.FilePath(wasmPath)
	cfg.MemoryLimitPages = 512
	if err := cp.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "wasm-stop-sync"}, cfg); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	cp.BindNetworkHost(host)
	if err := cp.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Concurrent Engine.Stop calls must both synchronize cleanly under -race.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- cp.Stop(context.Background())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Stop failed: %v", err)
		}
	}

	// Verify EventBus close automatically stops DecoratorPlugin when Stop wasn't called directly.
	host2 := &fakeNetworkHost{}
	dp := NewDecorator()
	dcfg := NewDecoratorConfig()
	dcfg.WasmFile = schema.FilePath(wasmPath)
	dcfg.MemoryLimitPages = 512
	if err := dp.Provision(contract.ProvisionContext{NetworkID: "default", InstanceID: "wasm-bus-close"}, dcfg); err != nil {
		t.Fatalf("Provision decorator: %v", err)
	}
	dp.BindNetworkHost(host2)
	if err := dp.Start(context.Background()); err != nil {
		t.Fatalf("Start decorator: %v", err)
	}
	host2.CloseEvents()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if dp.Engine().stopped.Load() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !dp.Engine().stopped.Load() {
		t.Fatal("expected EventBus close watcher to stop WASM decorator engine")
	}
	_ = dp.Stop(context.Background())
}
