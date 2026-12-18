package wasm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/plugins/bridge/protocol"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

const (
	hostModuleName = "cwm"
	hostLogFunc    = "cwm_log"

	guestAllocFunc = "cwm_alloc"
	guestFreeFunc  = "cwm_free"
	guestCallFunc  = "cwm_call"

	maxGuestLogBytes = 8192
)

// EngineOptions configures a sandboxed wazero WASM Engine.
type EngineOptions struct {
	Slot             string // "codec" | "decorator" | "service"
	PluginType       string
	InstanceID       string
	NetworkID        string
	WasmPath         string
	WasmBytes        []byte
	Config           WASMConfig
	Logger           *slog.Logger
	CompilationCache wazero.CompilationCache
}

type wasmInstance struct {
	mod       api.Module
	allocFn   api.Function
	freeFn    api.Function
	freeArity int
	callFn    api.Function
}

// Engine manages a pure-Go wazero runtime, compiled module, WASI preview1 imports,
// cwm host logging import, and serialized guest RPC execution with memory & time bounds.
type Engine struct {
	opts       EngineOptions
	cfg        WASMConfig
	maxPayload int
	logger     *slog.Logger
	initConfig json.RawMessage

	nextReqID atomic.Uint64

	stopCtx    context.Context
	stopCancel context.CancelFunc
	stopped    atomic.Bool
	stopDone   chan struct{}
	stopErr    error

	// sem is a 1-slot semaphore protecting runtime/compiled/inst so waiters honor ctx.Done().
	sem      chan struct{}
	cache    wazero.CompilationCache
	rt       wazero.Runtime
	compiled wazero.CompiledModule
	inst     *wasmInstance
}

// NewEngine creates an unstarted wazero WASM Engine.
func NewEngine(opts EngineOptions) (*Engine, error) {
	if len(opts.WasmBytes) == 0 {
		return nil, errors.New("bridge wasm: empty wasm module bytes")
	}
	cfg := opts.Config
	cfg.applyDefaults()
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var initCfg json.RawMessage
	if len(cfg.ConfigJSON) > 0 {
		raw, err := json.Marshal(cfg.ConfigJSON)
		if err != nil {
			return nil, fmt.Errorf("bridge wasm: marshal config_json: %w", err)
		}
		initCfg = raw
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &Engine{
		opts:       opts,
		cfg:        cfg,
		maxPayload: protocol.NormalizeMaxPayload(int(cfg.MaxPayloadBytes)),
		logger:     logger,
		initConfig: initCfg,
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		stopDone:   make(chan struct{}),
		sem:        make(chan struct{}, 1),
		cache:      opts.CompilationCache,
	}, nil
}

// SetCompilationCache configures an optional runtime-scoped wazero CompilationCache
// before the engine's wazero runtime is initialized.
func (e *Engine) SetCompilationCache(cache wazero.CompilationCache) {
	if cache == nil || e.stopped.Load() {
		return
	}
	e.sem <- struct{}{}
	if e.rt == nil && !e.stopped.Load() {
		e.cache = cache
	}
	<-e.sem
}

func (e *Engine) acquire(ctx context.Context) error {
	if e.stopped.Load() {
		return contract.ErrClosed
	}
	select {
	case e.sem <- struct{}{}:
		if e.stopped.Load() {
			<-e.sem
			return contract.ErrClosed
		}
		return nil
	case <-e.stopCtx.Done():
		return contract.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) release() {
	<-e.sem
}

// Start compiles and instantiates the WASM module and completes the bridge.init handshake.
func (e *Engine) Start(ctx context.Context) error {
	compileCtx, cancelCompile := e.deriveCompileContext(ctx)
	defer cancelCompile()
	if err := e.acquire(compileCtx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	defer e.release()
	_, err := e.ensureInstanceLocked(ctx, compileCtx)
	return err
}

// Call executes a single JSON RPC method through the guest cwm_call ABI.
// Enforces per-call timeout, cancellation, memory limits, and automatic fresh-instance recovery
// if a previous call trapped or timed out.
func (e *Engine) Call(ctx context.Context, method string, params any, out any) error {
	compileCtx, cancelCompile := e.deriveCompileContext(ctx)
	defer cancelCompile()

	if err := e.acquire(compileCtx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	defer e.release()

	inst, err := e.ensureInstanceLocked(ctx, compileCtx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}

	callCtx, cancelCall := e.deriveCallContext(ctx)
	defer cancelCall()
	return e.callOnInstanceLocked(callCtx, inst, method, params, out)
}

// Stop sends best-effort bridge.shutdown and closes the wazero runtime and all instances.
// Idempotent and synchronous: concurrent callers wait until shutdown completes or ctx expires.
func (e *Engine) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if e.stopped.Swap(true) {
		select {
		case <-e.stopDone:
			return e.stopErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer close(e.stopDone)

	// Cancel any in-flight WASM execution promptly via WithCloseOnContextDone.
	e.stopCancel()

	// Wait for any active call to release the semaphore before closing runtime.
	e.sem <- struct{}{}
	defer func() { <-e.sem }()

	closeCtx := ctx
	if closeCtx.Err() != nil {
		var cancel context.CancelFunc
		closeCtx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
	}

	if inst := e.inst; inst != nil && !inst.mod.IsClosed() {
		shutCtx, shutCancel := context.WithTimeout(closeCtx, 500*time.Millisecond)
		var shutRes protocol.ShutdownResult
		_ = e.callOnInstanceLocked(shutCtx, inst, protocol.MethodBridgeShutdown, protocol.ShutdownParams{Reason: "stop"}, &shutRes)
		shutCancel()
		if !inst.mod.IsClosed() {
			_ = inst.mod.Close(closeCtx)
		}
	}
	e.inst = nil

	var closeErr error
	if e.rt != nil {
		closeErr = e.rt.Close(closeCtx)
		e.rt = nil
		e.compiled = nil
	}
	e.stopErr = closeErr
	return closeErr
}

func (e *Engine) deriveCompileContext(parent context.Context) (context.Context, context.CancelFunc) {
	derived, cancelDerived := context.WithCancel(parent)
	stopAfter := context.AfterFunc(e.stopCtx, cancelDerived)
	return derived, func() {
		stopAfter()
		cancelDerived()
	}
}

func (e *Engine) deriveInitContext(parent context.Context) (context.Context, context.CancelFunc) {
	base := parent
	var cancelTimeout context.CancelFunc = func() {}
	initBudget := max(e.cfg.CallTimeout.AsDuration(), 30*time.Second)
	if dl, ok := base.Deadline(); !ok || time.Until(dl) > initBudget {
		base, cancelTimeout = context.WithTimeout(base, initBudget)
	}
	derived, cancelDerived := context.WithCancel(base)
	stopAfter := context.AfterFunc(e.stopCtx, cancelDerived)
	return derived, func() {
		stopAfter()
		cancelDerived()
		cancelTimeout()
	}
}

func (e *Engine) deriveCallContext(parent context.Context) (context.Context, context.CancelFunc) {
	base := parent
	var cancelTimeout context.CancelFunc = func() {}
	if d := e.cfg.CallTimeout.AsDuration(); d > 0 {
		if dl, ok := base.Deadline(); !ok || time.Until(dl) > d {
			base, cancelTimeout = context.WithTimeout(base, d)
		}
	}
	derived, cancelDerived := context.WithCancel(base)
	stopAfter := context.AfterFunc(e.stopCtx, cancelDerived)
	return derived, func() {
		stopAfter()
		cancelDerived()
		cancelTimeout()
	}
}

func (e *Engine) ensureRuntimeLocked(ctx context.Context) error {
	if e.rt != nil && e.compiled != nil {
		return nil
	}
	bgCtx := context.Background()
	rc := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(e.cfg.MemoryLimitPages).
		WithCloseOnContextDone(true)
	if e.cache != nil {
		rc = rc.WithCompilationCache(e.cache)
	}

	rt := wazero.NewRuntimeWithConfig(bgCtx, rc)

	if _, err := wasi_snapshot_preview1.Instantiate(bgCtx, rt); err != nil {
		_ = rt.Close(bgCtx)
		return fmt.Errorf("bridge wasm: instantiate WASI preview1: %w", err)
	}

	if _, err := rt.NewHostModuleBuilder(hostModuleName).
		NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(e.hostLog), []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}, nil).
		Export(hostLogFunc).
		Instantiate(bgCtx); err != nil {
		_ = rt.Close(bgCtx)
		return fmt.Errorf("bridge wasm: instantiate host module %q: %w", hostModuleName, err)
	}

	compiled, err := rt.CompileModule(ctx, e.opts.WasmBytes)
	if err != nil {
		_ = rt.Close(bgCtx)
		return fmt.Errorf("bridge wasm: compile module %q: %w", e.opts.WasmPath, err)
	}

	e.rt = rt
	e.compiled = compiled
	return nil
}

func (e *Engine) ensureInstanceLocked(parentCtx, compileCtx context.Context) (*wasmInstance, error) {
	if err := e.ensureRuntimeLocked(compileCtx); err != nil {
		return nil, err
	}
	if e.inst != nil && !e.inst.mod.IsClosed() {
		return e.inst, nil
	}

	initCtx, cancelInit := e.deriveInitContext(parentCtx)
	defer cancelInit()

	modCfg := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions(). // Explicit reactor initialization via _initialize if present.
		WithRandSource(rand.Reader).
		WithSysWalltime().
		WithSysNanotime().
		WithSysNanosleep().
		WithStdout(newWasmLogWriter(e.logger, e.opts.PluginType, e.opts.InstanceID, "stdout")).
		WithStderr(newWasmLogWriter(e.logger, e.opts.PluginType, e.opts.InstanceID, "stderr"))

	mod, err := e.rt.InstantiateModule(initCtx, e.compiled, modCfg)
	if err != nil {
		return nil, fmt.Errorf("bridge wasm: instantiate module %q: %w", e.opts.WasmPath, err)
	}

	inst, err := bindGuestABI(mod)
	if err != nil {
		_ = mod.Close(context.Background())
		return nil, err
	}

	if initFn := mod.ExportedFunction("_initialize"); initFn != nil {
		if _, err := initFn.Call(initCtx); err != nil {
			_ = mod.Close(context.Background())
			if ctxErr := initCtx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, fmt.Errorf("bridge wasm: _initialize failed: %w", err)
		}
	}

	var initRes protocol.InitResult
	if err := e.callOnInstanceLocked(initCtx, inst, protocol.MethodBridgeInit, protocol.InitParams{
		Slot:       e.opts.Slot,
		PluginType: e.opts.PluginType,
		InstanceID: e.opts.InstanceID,
		NetworkID:  e.opts.NetworkID,
		Config:     e.initConfig,
	}, &initRes); err != nil {
		_ = mod.Close(context.Background())
		return nil, fmt.Errorf("bridge wasm: init handshake failed: %w", err)
	}
	if initRes.ProtocolVersion != 0 && initRes.ProtocolVersion != protocol.ProtocolVersion {
		_ = mod.Close(context.Background())
		return nil, fmt.Errorf("bridge wasm: incompatible guest protocol version %d (expected %d)", initRes.ProtocolVersion, protocol.ProtocolVersion)
	}

	e.inst = inst
	e.logger.Info("wasm bridge module instantiated",
		"bridge", "wasm",
		"plugin_type", e.opts.PluginType,
		"instance_id", e.opts.InstanceID,
		"memory_limit_pages", e.cfg.MemoryLimitPages,
		"guest_name", initRes.PluginName,
	)
	return inst, nil
}

func bindGuestABI(mod api.Module) (*wasmInstance, error) {
	if mod.Memory() == nil {
		return nil, errors.New("bridge wasm: guest module must export linear memory named \"memory\"")
	}
	allocFn := mod.ExportedFunction(guestAllocFunc)
	if allocFn == nil {
		return nil, fmt.Errorf("bridge wasm: guest module missing required export %q", guestAllocFunc)
	}
	allocParams := allocFn.Definition().ParamTypes()
	allocResults := allocFn.Definition().ResultTypes()
	if len(allocParams) != 1 || allocParams[0] != api.ValueTypeI32 ||
		len(allocResults) != 1 || allocResults[0] != api.ValueTypeI32 {
		return nil, fmt.Errorf("bridge wasm: %q must have signature (i32) -> i32", guestAllocFunc)
	}

	freeFn := mod.ExportedFunction(guestFreeFunc)
	if freeFn == nil {
		return nil, fmt.Errorf("bridge wasm: guest module missing required export %q", guestFreeFunc)
	}
	freeParams := freeFn.Definition().ParamTypes()
	freeResults := freeFn.Definition().ResultTypes()
	freeArity := len(freeParams)
	if len(freeResults) != 0 ||
		(freeArity != 1 && freeArity != 2) ||
		freeParams[0] != api.ValueTypeI32 ||
		(freeArity == 2 && freeParams[1] != api.ValueTypeI32) {
		return nil, fmt.Errorf("bridge wasm: %q must have signature (i32, i32) -> () or (i32) -> ()", guestFreeFunc)
	}

	callFn := mod.ExportedFunction(guestCallFunc)
	if callFn == nil {
		return nil, fmt.Errorf("bridge wasm: guest module missing required export %q", guestCallFunc)
	}
	callParams := callFn.Definition().ParamTypes()
	callResults := callFn.Definition().ResultTypes()
	if len(callParams) != 2 || callParams[0] != api.ValueTypeI32 || callParams[1] != api.ValueTypeI32 ||
		len(callResults) != 1 || callResults[0] != api.ValueTypeI64 {
		return nil, fmt.Errorf("bridge wasm: %q must have signature (i32, i32) -> i64", guestCallFunc)
	}

	return &wasmInstance{
		mod:       mod,
		allocFn:   allocFn,
		freeFn:    freeFn,
		freeArity: freeArity,
		callFn:    callFn,
	}, nil
}

func (e *Engine) callOnInstanceLocked(ctx context.Context, inst *wasmInstance, method string, params any, out any) (retErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := e.nextReqID.Add(1)
	dl, _ := ctx.Deadline()
	reqBytes, err := protocol.MarshalRequest(id, method, params, dl, e.maxPayload)
	if err != nil {
		return err
	}

	reqLen := uint32(len(reqBytes))
	allocRes, err := inst.allocFn.Call(ctx, uint64(reqLen))
	if err != nil {
		e.invalidateIfTaintedLocked(inst, ctx)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("bridge wasm: %s(%d) failed: %w", guestAllocFunc, reqLen, err)
	}
	reqPtr := uint32(allocRes[0])
	if reqPtr == 0 {
		return fmt.Errorf("bridge wasm: guest %s(%d) returned null pointer (out of memory)", guestAllocFunc, reqLen)
	}

	defer func() {
		if !inst.mod.IsClosed() {
			freeCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
			defer cancel()
			if ferr := e.freeGuestBytesLocked(freeCtx, inst, reqPtr, reqLen); ferr != nil && retErr == nil {
				retErr = fmt.Errorf("bridge wasm: %s(req) failed: %w", guestFreeFunc, ferr)
			}
		}
	}()

	if !inst.mod.Memory().Write(reqPtr, reqBytes) {
		return fmt.Errorf("bridge wasm: guest memory write out of bounds (ptr=%d len=%d)", reqPtr, reqLen)
	}

	callRes, err := inst.callFn.Call(ctx, uint64(reqPtr), uint64(reqLen))
	if err != nil {
		e.invalidateIfTaintedLocked(inst, ctx)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("bridge wasm: %s(%q) failed: %w", guestCallFunc, method, err)
	}

	packed := callRes[0]
	respPtr := uint32(packed >> 32)
	respLen := uint32(packed & 0xFFFFFFFF)
	if respLen == 0 {
		return fmt.Errorf("bridge wasm: %s(%q) returned empty/null response", guestCallFunc, method)
	}
	if uint64(respLen) > uint64(e.maxPayload) {
		if respPtr != 0 && !inst.mod.IsClosed() {
			_ = e.freeGuestBytesLocked(ctx, inst, respPtr, respLen)
		}
		return fmt.Errorf("bridge wasm: response size %d exceeds max %d: %w", respLen, e.maxPayload, contract.ErrFrameTooLarge)
	}

	rawResp, ok := inst.mod.Memory().Read(respPtr, respLen)
	if !ok {
		return fmt.Errorf("bridge wasm: response memory out of bounds (ptr=%d len=%d)", respPtr, respLen)
	}
	respCopy := append([]byte(nil), rawResp...)
	if respPtr != 0 && !inst.mod.IsClosed() {
		if ferr := e.freeGuestBytesLocked(ctx, inst, respPtr, respLen); ferr != nil {
			return fmt.Errorf("bridge wasm: %s(resp) failed: %w", guestFreeFunc, ferr)
		}
	}

	resp, err := protocol.DecodeResponse(respCopy, id)
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return resp.Error
	}
	if out != nil && len(resp.Result) > 0 && string(resp.Result) != "null" {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("bridge wasm: decode %q result: %w", method, err)
		}
	}
	return nil
}

func (e *Engine) freeGuestBytesLocked(ctx context.Context, inst *wasmInstance, ptr, length uint32) error {
	var err error
	if inst.freeArity == 1 {
		_, err = inst.freeFn.Call(ctx, uint64(ptr))
	} else {
		_, err = inst.freeFn.Call(ctx, uint64(ptr), uint64(length))
	}
	if err != nil {
		e.invalidateIfTaintedLocked(inst, ctx)
		return err
	}
	return nil
}

func (e *Engine) invalidateIfTaintedLocked(inst *wasmInstance, ctx context.Context) {
	// Any WASM trap, timeout, or context cancellation taints the instance; close and discard it
	// so the next call transparently instantiates a clean module from e.compiled.
	if inst != nil {
		if !inst.mod.IsClosed() {
			_ = inst.mod.Close(context.Background())
		}
		if e.inst == inst {
			e.inst = nil
		}
	}
	_ = ctx
}

// hostLog implements host import cwm.cwm_log(level: i32, ptr: i32, len: i32).
func (e *Engine) hostLog(ctx context.Context, mod api.Module, stack []uint64) {
	level := int32(api.DecodeI32(stack[0]))
	ptr := api.DecodeU32(stack[1])
	length := api.DecodeU32(stack[2])
	if length == 0 || mod.Memory() == nil {
		return
	}
	if length > maxGuestLogBytes {
		length = maxGuestLogBytes
	}
	raw, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return
	}
	msg := strings.TrimSpace(string(raw))
	if msg == "" {
		return
	}
	var slogLvl slog.Level
	switch {
	case level <= 0:
		slogLvl = slog.LevelDebug
	case level == 1:
		slogLvl = slog.LevelInfo
	case level == 2:
		slogLvl = slog.LevelWarn
	default:
		slogLvl = slog.LevelError
	}
	e.logger.Log(ctx, slogLvl, msg,
		"bridge", "wasm",
		"plugin_type", e.opts.PluginType,
		"instance_id", e.opts.InstanceID,
	)
}

type wasmLogWriter struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	logger     *slog.Logger
	pluginType string
	instanceID string
	stream     string
}

func newWasmLogWriter(logger *slog.Logger, pluginType, instanceID, stream string) *wasmLogWriter {
	return &wasmLogWriter{
		logger:     logger,
		pluginType: pluginType,
		instanceID: instanceID,
		stream:     stream,
	}
}

func (w *wasmLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := len(p)
	for len(p) > 0 {
		idx := bytes.IndexByte(p, '\n')
		if idx < 0 {
			rem := maxGuestLogBytes - w.buf.Len()
			if rem > 0 {
				if len(p) > rem {
					w.buf.Write(p[:rem])
				} else {
					w.buf.Write(p)
				}
			}
			break
		}
		chunk := p[:idx]
		p = p[idx+1:]
		rem := maxGuestLogBytes - w.buf.Len()
		if rem > 0 {
			if len(chunk) > rem {
				w.buf.Write(chunk[:rem])
			} else {
				w.buf.Write(chunk)
			}
		}
		line := strings.TrimSpace(w.buf.String())
		w.buf.Reset()
		if line != "" && w.logger != nil {
			w.logger.Info(line,
				"bridge", "wasm",
				"plugin_type", w.pluginType,
				"instance_id", w.instanceID,
				"stream", w.stream,
			)
		}
	}
	return total, nil
}
