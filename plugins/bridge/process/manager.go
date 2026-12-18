package process

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/plugins/bridge/protocol"
)

const (
	maxStderrLineBytes = 64 * 1024
	maxRestartBackoff  = 30 * time.Second
)

// ErrMaxRestartsExceeded is returned when the external process exceeds its configured max_restarts.
var ErrMaxRestartsExceeded = errors.New("bridge process: exceeded max_restarts")

// ManagerOptions configures a Manager instance.
type ManagerOptions struct {
	Slot        string // "codec" | "decorator" | "service"
	PluginType  string
	InstanceID  string
	NetworkID   string
	ResolvedCmd string
	Config      ProcessConfig
	Logger      *slog.Logger
}

// ManagerStats exposes diagnostic counters (useful for monitoring and tests).
type ManagerStats struct {
	PID                int
	Running            bool
	TotalStarts        int
	TotalCrashes       int
	ConsecutiveCrashes int
}

type callResult struct {
	resp *protocol.Response
	err  error
}

type procInstance struct {
	cmd        *exec.Cmd
	pid        int
	procCancel context.CancelFunc
	stdin      io.WriteCloser
	stdout     io.ReadCloser
	stderr     io.ReadCloser
	maxPayload int
	logger     *slog.Logger
	pluginType string
	instanceID string

	writeMu sync.Mutex

	pendMu   sync.Mutex
	pending  map[uint64]chan callResult
	closed   bool
	closeErr error

	ioWG     sync.WaitGroup
	done     chan struct{}
	stopping atomic.Bool
}

// Manager supervises a single external bridge subprocess and multiplexes RPC calls over stdio.
type Manager struct {
	opts       ManagerOptions
	cfg        ProcessConfig
	maxPayload int
	logger     *slog.Logger
	initConfig json.RawMessage

	nextReqID atomic.Uint64

	backoffCtx    context.Context
	backoffCancel context.CancelFunc

	mu                 sync.Mutex
	current            *procInstance
	starting           bool
	restarting         bool
	stopped            bool
	permanentErr       error
	stateCh            chan struct{}
	totalStarts        int
	totalCrashes       int
	consecutiveCrashes int
	lastInit           *protocol.InitResult

	supWG sync.WaitGroup
}

// NewManager creates an unstarted external process Manager.
func NewManager(opts ManagerOptions) (*Manager, error) {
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
			return nil, fmt.Errorf("bridge process: marshal config_json: %w", err)
		}
		initCfg = raw
	}

	backoffCtx, backoffCancel := context.WithCancel(context.Background())
	return &Manager{
		opts:          opts,
		cfg:           cfg,
		maxPayload:    protocol.NormalizeMaxPayload(int(cfg.MaxPayloadBytes)),
		logger:        logger,
		initConfig:    initCfg,
		backoffCtx:    backoffCtx,
		backoffCancel: backoffCancel,
		stateCh:       make(chan struct{}),
	}, nil
}

// Stats returns a snapshot of supervisor counters.
func (m *Manager) Stats() ManagerStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := ManagerStats{
		TotalStarts:        m.totalStarts,
		TotalCrashes:       m.totalCrashes,
		ConsecutiveCrashes: m.consecutiveCrashes,
	}
	if m.current != nil {
		st.Running = true
		st.PID = m.current.pid
	}
	return st
}

// Start spawns the external process and completes the bridge.init handshake.
func (m *Manager) Start(ctx context.Context) error {
	_, err := m.ensureRunning(ctx)
	return err
}

// Call executes a single RPC method against the managed external process,
// enforcing per-call timeouts, cancellation notifications, and transparent restart waiting.
func (m *Manager) Call(ctx context.Context, method string, params any, out any) error {
	inst, err := m.ensureRunning(ctx)
	if err != nil {
		return err
	}
	callCtx, cancel := m.withCallTimeout(ctx)
	defer cancel()

	err = m.callInstance(callCtx, inst, method, params, out)
	if err == nil && method != protocol.MethodBridgeInit && method != protocol.MethodBridgeShutdown {
		m.mu.Lock()
		if m.current == inst {
			m.consecutiveCrashes = 0
		}
		m.mu.Unlock()
	}
	return err
}

// Stop gracefully shuts down the external process (bridge.shutdown -> wait -> SIGTERM -> SIGKILL)
// and waits for all background goroutines to exit. Idempotent.
func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		m.supWG.Wait()
		return nil
	}
	m.stopped = true
	inst := m.current
	m.current = nil
	m.notifyStateLocked()
	m.mu.Unlock()

	m.backoffCancel()

	if inst != nil {
		m.stopInstanceGracefully(ctx, inst)
	}
	m.supWG.Wait()
	return nil
}

func (m *Manager) notifyStateLocked() {
	close(m.stateCh)
	m.stateCh = make(chan struct{})
}

func (m *Manager) ensureRunning(ctx context.Context) (*procInstance, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			return nil, contract.ErrClosed
		}
		if m.current != nil {
			inst := m.current
			if !inst.isClosed() {
				m.mu.Unlock()
				return inst, nil
			}
			// Current process has lost stdout/closed and waitLoop is finishing cleanup & restart transition.
			waitCh := m.stateCh
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if m.permanentErr != nil {
			err := m.permanentErr
			m.mu.Unlock()
			return nil, err
		}
		if m.starting || m.restarting {
			waitCh := m.stateCh
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		m.starting = true
		m.supWG.Add(1)
		m.mu.Unlock()

		inst, initRes, err := m.spawnAndInit(ctx)

		m.mu.Lock()
		m.starting = false
		if err != nil {
			m.notifyStateLocked()
			m.mu.Unlock()
			m.supWG.Done()
			return nil, err
		}
		if m.stopped {
			m.notifyStateLocked()
			m.mu.Unlock()
			m.stopInstanceGracefully(context.Background(), inst)
			m.supWG.Done()
			return nil, contract.ErrClosed
		}
		m.current = inst
		m.lastInit = initRes
		m.totalStarts++
		m.notifyStateLocked()
		m.mu.Unlock()
		m.supWG.Done()
		return inst, nil
	}
}

func (m *Manager) spawnAndInit(ctx context.Context) (*procInstance, *protocol.InitResult, error) {
	startupTimeout := m.cfg.StartupTimeout.AsDuration()
	if startupTimeout <= 0 {
		startupTimeout = defaultStartupTimeout
	}
	initCtx, cancelInit := context.WithTimeout(ctx, startupTimeout)
	defer cancelInit()
	stopCancelInit := context.AfterFunc(m.backoffCtx, cancelInit)
	defer stopCancelInit()

	procCtx, procCancel := context.WithCancel(context.Background())

	// Direct execution without any shell wrapper (anti-injection invariant).
	cmd := exec.CommandContext(procCtx, m.opts.ResolvedCmd, m.cfg.Args...)
	if m.cfg.WorkingDir != "" {
		cmd.Dir = m.cfg.WorkingDir
	}
	cmd.Env = buildProcessEnv(m.cfg.Env)
	configureProcAttr(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		procCancel()
		return nil, nil, fmt.Errorf("bridge process: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		procCancel()
		return nil, nil, fmt.Errorf("bridge process: stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		procCancel()
		return nil, nil, fmt.Errorf("bridge process: stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		procCancel()
		return nil, nil, fmt.Errorf("bridge process: start %q: %w", m.opts.ResolvedCmd, err)
	}

	inst := &procInstance{
		cmd:        cmd,
		pid:        cmd.Process.Pid,
		procCancel: procCancel,
		stdin:      stdin,
		stdout:     stdout,
		stderr:     stderr,
		maxPayload: m.maxPayload,
		logger:     m.logger,
		pluginType: m.opts.PluginType,
		instanceID: m.opts.InstanceID,
		pending:    make(map[uint64]chan callResult),
		done:       make(chan struct{}),
	}

	inst.ioWG.Add(2)
	go inst.stderrLoop()
	go inst.readLoop()

	m.supWG.Add(1)
	go m.waitLoop(inst)

	var initRes protocol.InitResult
	err = m.callInstance(initCtx, inst, protocol.MethodBridgeInit, protocol.InitParams{
		Slot:       m.opts.Slot,
		PluginType: m.opts.PluginType,
		InstanceID: m.opts.InstanceID,
		NetworkID:  m.opts.NetworkID,
		Config:     m.initConfig,
	}, &initRes)
	if err != nil {
		m.forceKillInstance(inst)
		return nil, nil, fmt.Errorf("bridge process: init handshake failed: %w", err)
	}
	if initRes.ProtocolVersion != 0 && initRes.ProtocolVersion != protocol.ProtocolVersion {
		m.forceKillInstance(inst)
		return nil, nil, fmt.Errorf("bridge process: incompatible guest protocol version %d (expected %d)", initRes.ProtocolVersion, protocol.ProtocolVersion)
	}

	m.logger.Info("external bridge process started",
		"bridge", "external_process",
		"plugin_type", m.opts.PluginType,
		"instance_id", m.opts.InstanceID,
		"pid", inst.pid,
		"guest_name", initRes.PluginName,
	)
	return inst, &initRes, nil
}

func (m *Manager) waitLoop(inst *procInstance) {
	defer m.supWG.Done()
	defer close(inst.done)
	defer inst.procCancel()

	// Per os/exec contract, complete all stdout/stderr reads before calling cmd.Wait.
	inst.ioWG.Wait()
	waitErr := inst.cmd.Wait()
	inst.failAllPending(fmt.Errorf("bridge process (pid=%d) exited: %w", inst.pid, waitErr))

	m.onProcessExit(inst, waitErr)
}

func (m *Manager) onProcessExit(inst *procInstance, waitErr error) {
	m.mu.Lock()
	if m.stopped || m.current != inst {
		m.mu.Unlock()
		return
	}
	m.current = nil
	m.totalCrashes++
	m.consecutiveCrashes++
	attempt := m.consecutiveCrashes
	maxRestarts := m.cfg.MaxRestarts
	baseBackoff := m.cfg.RestartBackoff.AsDuration()

	m.logger.Warn("external bridge process exited unexpectedly",
		"bridge", "external_process",
		"plugin_type", m.opts.PluginType,
		"instance_id", m.opts.InstanceID,
		"pid", inst.pid,
		"consecutive_crashes", attempt,
		"max_restarts", maxRestarts,
		"err", waitErr,
	)

	if attempt > maxRestarts {
		m.permanentErr = fmt.Errorf("%w (%d): %v", ErrMaxRestartsExceeded, maxRestarts, waitErr)
		m.notifyStateLocked()
		m.mu.Unlock()
		return
	}

	m.restarting = true
	m.notifyStateLocked()
	m.mu.Unlock()

	m.supWG.Add(1)
	go m.restartLoop(attempt, baseBackoff)
}

func (m *Manager) restartLoop(attempt int, baseBackoff time.Duration) {
	defer m.supWG.Done()

	for {
		delay := computeBackoff(baseBackoff, attempt)
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-m.backoffCtx.Done():
				timer.Stop()
				m.mu.Lock()
				m.restarting = false
				m.notifyStateLocked()
				m.mu.Unlock()
				return
			}
		}

		m.mu.Lock()
		if m.stopped {
			m.restarting = false
			m.notifyStateLocked()
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

		inst, initRes, err := m.spawnAndInit(m.backoffCtx)
		if err == nil {
			m.mu.Lock()
			if m.stopped {
				m.restarting = false
				m.notifyStateLocked()
				m.mu.Unlock()
				m.stopInstanceGracefully(context.Background(), inst)
				return
			}
			m.current = inst
			m.lastInit = initRes
			m.totalStarts++
			m.restarting = false
			m.notifyStateLocked()
			m.mu.Unlock()
			return
		}

		m.mu.Lock()
		if m.stopped {
			m.restarting = false
			m.notifyStateLocked()
			m.mu.Unlock()
			return
		}
		m.totalCrashes++
		m.consecutiveCrashes++
		attempt = m.consecutiveCrashes
		if attempt > m.cfg.MaxRestarts {
			m.restarting = false
			m.permanentErr = fmt.Errorf("%w (%d): %v", ErrMaxRestartsExceeded, m.cfg.MaxRestarts, err)
			m.notifyStateLocked()
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
	}
}

func computeBackoff(base time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	if attempt <= 1 {
		return min(base, maxRestartBackoff)
	}
	shift := min(attempt-1, 10)
	d := base << shift
	if d <= 0 || d > maxRestartBackoff {
		return maxRestartBackoff
	}
	return d
}

func (m *Manager) withCallTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	d := m.cfg.CallTimeout.AsDuration()
	if d <= 0 {
		return ctx, func() {}
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (m *Manager) callInstance(ctx context.Context, inst *procInstance, method string, params any, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := m.nextReqID.Add(1)
	dl, _ := ctx.Deadline()
	reqBytes, err := protocol.MarshalRequest(id, method, params, dl, m.maxPayload)
	if err != nil {
		return err
	}

	respCh := make(chan callResult, 1)
	inst.pendMu.Lock()
	if inst.closed {
		closeErr := inst.closeErr
		inst.pendMu.Unlock()
		if closeErr == nil {
			closeErr = contract.ErrClosed
		}
		return closeErr
	}
	inst.pending[id] = respCh
	inst.pendMu.Unlock()

	if err := inst.writeFrame(reqBytes); err != nil {
		inst.removePending(id)
		return fmt.Errorf("bridge process: write %q: %w", method, err)
	}

	select {
	case res := <-respCh:
		if res.err != nil {
			return res.err
		}
		if res.resp == nil {
			return errors.New("bridge process: empty response")
		}
		if res.resp.Error != nil {
			return res.resp.Error
		}
		if out != nil && len(res.resp.Result) > 0 && string(res.resp.Result) != "null" {
			if err := json.Unmarshal(res.resp.Result, out); err != nil {
				return fmt.Errorf("bridge process: decode %q result: %w", method, err)
			}
		}
		return nil

	case <-ctx.Done():
		inst.removePending(id)
		m.sendCancelBestEffort(inst, id)
		return ctx.Err()
	}
}

func (m *Manager) sendCancelBestEffort(inst *procInstance, targetID uint64) {
	raw, err := protocol.MarshalRequest(0, protocol.MethodBridgeCancel, protocol.CancelParams{
		TargetID: targetID,
	}, time.Time{}, m.maxPayload)
	if err != nil {
		return
	}
	_ = inst.writeFrame(raw)
}

func (m *Manager) stopInstanceGracefully(ctx context.Context, inst *procInstance) {
	inst.stopping.Store(true)
	shutdownTimeout := m.cfg.ShutdownTimeout.AsDuration()
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultShutdownTimeout
	}
	graceCtx := ctx
	var graceCancel context.CancelFunc
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > shutdownTimeout {
		graceCtx, graceCancel = context.WithTimeout(ctx, shutdownTimeout)
		defer graceCancel()
	}

	// Step 1: Send graceful bridge.shutdown RPC with up to half the graceful window.
	rpcBudget := shutdownTimeout / 2
	if dl, ok := graceCtx.Deadline(); ok {
		if rem := time.Until(dl) / 2; rem > 0 && rem < rpcBudget {
			rpcBudget = rem
		}
	}
	if rpcBudget < 50*time.Millisecond {
		rpcBudget = 50 * time.Millisecond
	}
	rpcCtx, cancelRPC := context.WithTimeout(graceCtx, rpcBudget)
	var shutRes protocol.ShutdownResult
	_ = m.callInstance(rpcCtx, inst, protocol.MethodBridgeShutdown, protocol.ShutdownParams{Reason: "stop"}, &shutRes)
	cancelRPC()

	// Step 2: Close stdin to signal EOF.
	inst.writeMu.Lock()
	_ = inst.stdin.Close()
	inst.writeMu.Unlock()

	// Step 3: Wait briefly for clean exit, then escalate to SIGTERM, then SIGKILL.
	termTimer := time.NewTimer(rpcBudget)
	defer termTimer.Stop()
	select {
	case <-inst.done:
		return
	case <-termTimer.C:
		terminateProcessGroup(inst.cmd)
	case <-graceCtx.Done():
		killProcessGroup(inst.cmd)
		inst.procCancel()
		<-inst.done
		return
	}

	select {
	case <-inst.done:
		return
	case <-graceCtx.Done():
		killProcessGroup(inst.cmd)
		inst.procCancel()
		<-inst.done
	}
}

func (m *Manager) forceKillInstance(inst *procInstance) {
	inst.stopping.Store(true)
	inst.writeMu.Lock()
	_ = inst.stdin.Close()
	inst.writeMu.Unlock()
	killProcessGroup(inst.cmd)
	inst.procCancel()
	<-inst.done
}

func (p *procInstance) writeFrame(payload []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return protocol.WriteFrame(p.stdin, payload, p.maxPayload)
}

func (p *procInstance) isClosed() bool {
	p.pendMu.Lock()
	closed := p.closed
	p.pendMu.Unlock()
	return closed
}

func (p *procInstance) removePending(id uint64) {
	p.pendMu.Lock()
	delete(p.pending, id)
	p.pendMu.Unlock()
}

func (p *procInstance) failAllPending(err error) {
	p.pendMu.Lock()
	if p.closed {
		p.pendMu.Unlock()
		return
	}
	p.closed = true
	p.closeErr = err
	pending := p.pending
	p.pending = nil
	p.pendMu.Unlock()

	for _, ch := range pending {
		ch <- callResult{err: err}
	}
}

func (p *procInstance) readLoop() {
	defer p.ioWG.Done()
	for {
		raw, err := protocol.ReadFrame(p.stdout, p.maxPayload)
		if err != nil {
			p.failAllPending(fmt.Errorf("bridge process stdout read: %w", err))
			if !p.stopping.Load() {
				// On framing desynchronization or unexpected stdout EOF while the child may
				// still hold stderr open, forcibly terminate the process group so stderrLoop
				// unblocks, waitLoop reaps the process, and crash recovery can proceed.
				p.writeMu.Lock()
				_ = p.stdin.Close()
				p.writeMu.Unlock()
				killProcessGroup(p.cmd)
				p.procCancel()
			}
			return
		}
		resp, err := protocol.DecodeResponse(raw, 0)
		if err != nil {
			p.logger.Warn("external bridge process returned invalid response frame",
				"bridge", "external_process",
				"plugin_type", p.pluginType,
				"pid", p.pid,
				"err", err,
			)
			continue
		}
		p.pendMu.Lock()
		ch, ok := p.pending[resp.ID]
		if ok {
			delete(p.pending, resp.ID)
		}
		p.pendMu.Unlock()
		if ok {
			ch <- callResult{resp: resp}
		}
	}
}

func (p *procInstance) stderrLoop() {
	defer p.ioWG.Done()
	reader := bufio.NewReaderSize(p.stderr, 8192)
	var lineBuf []byte
	for {
		frag, isPrefix, err := reader.ReadLine()
		if len(frag) > 0 {
			rem := maxStderrLineBytes - len(lineBuf)
			if rem > 0 {
				if len(frag) > rem {
					lineBuf = append(lineBuf, frag[:rem]...)
				} else {
					lineBuf = append(lineBuf, frag...)
				}
			}
		}
		if !isPrefix && len(lineBuf) > 0 {
			p.logStderrLine(string(lineBuf))
			lineBuf = lineBuf[:0]
		} else if len(lineBuf) >= maxStderrLineBytes {
			p.logStderrLine(string(lineBuf))
			lineBuf = lineBuf[:0]
		}
		if err != nil {
			if len(lineBuf) > 0 {
				p.logStderrLine(string(lineBuf))
			}
			return
		}
	}
}

func (p *procInstance) logStderrLine(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	// Support optional structured JSON lines emitted on stderr by well-behaved guest binaries.
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
		var entry struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if err := json.Unmarshal([]byte(trimmed), &entry); err == nil && entry.Msg != "" {
			lvl := parseLogLevel(entry.Level)
			p.logger.Log(context.Background(), lvl, entry.Msg,
				"bridge", "external_process",
				"plugin_type", p.pluginType,
				"instance_id", p.instanceID,
				"pid", p.pid,
				"stream", "stderr",
			)
			return
		}
	}
	p.logger.Info(trimmed,
		"bridge", "external_process",
		"plugin_type", p.pluginType,
		"instance_id", p.instanceID,
		"pid", p.pid,
		"stream", "stderr",
	)
}

func parseLogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error", "err", "fatal":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func buildProcessEnv(extra map[string]string) []string {
	inherited := os.Environ()
	out := make([]string, 0, len(inherited)+len(extra))
	for _, kv := range inherited {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if shouldScrubInheritedEnv(k) {
			continue
		}
		if _, overridden := extra[k]; overridden {
			continue
		}
		out = append(out, kv)
	}
	if len(extra) == 0 {
		return out
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+extra[k])
	}
	return out
}

func shouldScrubInheritedEnv(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if strings.HasPrefix(upper, "CWM_PARAM_") {
		return true
	}
	return protocol.IsSensitiveKey(key)
}
