package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/templates"
	"github.com/spf13/cobra"
)

const (
	defaultLogMaxSize  int64 = 10 * 1024 * 1024
	defaultLogMaxFiles int   = 5
)

type fatalAuthNotice struct {
	netID model.NetworkID
	err   error
}

type engineLifecycleEvent struct {
	Type     string    `json:"type"`
	Time     time.Time `json:"time"`
	ExitCode *int      `json:"exit_code,omitempty"`
	Data     any       `json:"data,omitempty"`
}

func newUpCmd(opts *rootOptions) *cobra.Command {
	var profileFlag string
	var paramFlags []string
	var paramFile string
	var logFileFlag string
	var dryRun bool

	cmd := &cobra.Command{
		Use:     "up [-c <profile.jsonc> | <profile.jsonc>]",
		Aliases: []string{"run"},
		Short:   "启动组网节点并驻留前台运行",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 1 {
				return &exitError{code: 2, err: fmt.Errorf("expected at most 1 argument, got %d", len(args))}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			stdout := cmd.OutOrStdout()
			stderr := cmd.ErrOrStderr()

			emitStoppedJSON := func(code int, data any) {
				c := code
				_ = writeJSONLine(stdout, engineLifecycleEvent{
					Type:     "engine.stopped",
					Time:     time.Now().UTC(),
					ExitCode: &c,
					Data:     data,
				})
			}

			failWithCode := func(code int, msg string, suggestion string, diags []config.Diagnostic) error {
				if opts.format == formatJSON {
					data := map[string]any{"error": msg}
					if len(diags) > 0 {
						data["diagnostics"] = diags
					}
					emitStoppedJSON(code, data)
					return &exitError{code: code, printed: true}
				}
				if len(diags) > 0 {
					for _, d := range diags {
						fmt.Fprintln(stderr, d.String())
					}
				} else {
					fmt.Fprintf(stderr, "[ERR] %s\n", msg)
				}
				if suggestion != "" {
					fmt.Fprintf(stderr, "建议: %s\n", suggestion)
				}
				return &exitError{code: code, printed: true}
			}

			// Step 1: Parse profile argument and -p/--param assignments.
			profilePath, err := resolveProfileArg(profileFlag, args)
			if err != nil {
				return failWithCode(2, err.Error(), "请使用 --profile <path> 显式指定配置文件路径。", nil)
			}

			params, err := parseParamAssignments(paramFlags)
			if err != nil {
				return failWithCode(2, err.Error(), "请使用 -p key=value 格式传入参数。", nil)
			}

			// Step 2: Run 7-stage deterministic configuration loader.
			loadRes, err := config.Load(config.LoadOptions{
				ProfilePath:    profilePath,
				Params:         params,
				ParamFile:      paramFile,
				EnvLookup:      os.LookupEnv,
				BuiltinFS:      templates.FS,
				Registry:       registry.Default(),
				CheckPrivilege: isPrivileged,
			})
			if err != nil {
				code := 2
				suggestion := "请运行 `cwm validate --profile <path>` 检查并修正配置错误。"
				if errors.Is(err, config.ErrPrivilegeRequired) {
					code = 3
					suggestion = "当前配置启用了需要系统特权的插件，请使用管理员/Root 权限运行。"
				}
				return failWithCode(code, err.Error(), suggestion, diagnosticsOrFallback(err, profilePath))
			}

			// Step 3: Build slog.Logger (console always on stderr; optional rotating log file).
			consoleLevelStr := opts.logLevel
			if consoleLevelStr == "" {
				consoleLevelStr = loadRes.Root.Runtime.Console.Level
			}
			if consoleLevelStr == "" {
				consoleLevelStr = "info"
			}
			consoleLevel := parseSlogLevel(consoleLevelStr)
			consoleFormat := loadRes.Root.Runtime.Console.Format
			if consoleFormat == "" {
				consoleFormat = "auto"
			}
			var consoleHandler slog.Handler
			if consoleFormat == "json" {
				consoleHandler = slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: consoleLevel})
			} else {
				consoleHandler = slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: consoleLevel})
			}

			logFileDisplay := ""
			logFileAbs := ""
			if logFileFlag != "" {
				logFileDisplay = logFileFlag
				abs, err := filepath.Abs(logFileFlag)
				if err != nil {
					return failWithCode(1, fmt.Sprintf("resolve --log-file %q: %v", logFileFlag, err), "请检查日志文件路径是否有效。", nil)
				}
				logFileAbs = abs
			} else if loadRes.Root.Runtime.LogFile.Path != "" {
				logFileDisplay = string(loadRes.Root.Runtime.LogFile.Path)
				logFileAbs = loadRes.ResolvePath(loadRes.Root.Runtime.LogFile.Path)
			}

			var rotWriter *rotatingFileWriter
			rootHandler := consoleHandler
			if logFileAbs != "" {
				maxSize := loadRes.Root.Runtime.LogFile.MaxSize.Int64()
				if maxSize <= 0 {
					maxSize = defaultLogMaxSize
				}
				maxFiles := loadRes.Root.Runtime.LogFile.MaxFiles
				if maxFiles <= 0 {
					maxFiles = defaultLogMaxFiles
				}
				fileLevelStr := loadRes.Root.Runtime.LogFile.Level
				if fileLevelStr == "" {
					fileLevelStr = "debug"
				}
				var err error
				rotWriter, err = newRotatingFileWriter(logFileAbs, maxSize, maxFiles)
				if err != nil {
					return failWithCode(1, fmt.Sprintf("open log file %s: %v", logFileAbs, err), "请检查日志文件目录权限。", nil)
				}
				fileHandler := slog.NewJSONHandler(rotWriter, &slog.HandlerOptions{Level: parseSlogLevel(fileLevelStr)})
				rootHandler = newFanoutSlogHandler(consoleHandler, fileHandler)
			}
			closeLogWriter := func() {
				if rotWriter != nil {
					_ = rotWriter.Close()
					rotWriter = nil
				}
			}

			logger := slog.New(rootHandler)

			// Step 4: Provision engine (no ports opened yet).
			fatalAuthCh := make(chan fatalAuthNotice, 1)
			onFatalAuth := func(netID model.NetworkID, err error) {
				select {
				case fatalAuthCh <- fatalAuthNotice{netID: netID, err: err}:
				default:
				}
			}

			eng, err := runtime.NewEngine(
				loadRes,
				registry.Default(),
				runtime.WithVersion(Version),
				runtime.WithLogger(logger),
				runtime.WithFatalAuthHandler(onFatalAuth),
			)
			if err != nil {
				closeLogWriter()
				code := 2
				suggestion := "请检查密钥文件、证书路径或插件配置后重试。"
				if errors.Is(err, config.ErrPrivilegeRequired) {
					code = 3
					suggestion = "当前配置启用了需要系统特权的插件，请使用管理员/Root 权限运行。"
				}
				return failWithCode(code, err.Error(), suggestion, nil)
			}

			// Step 5: --dry-run exits 0 cleanly before opening ports or starting adminipc.
			if dryRun {
				closeLogWriter()
				if opts.format == formatJSON {
					emitStoppedJSON(0, map[string]any{
						"dry_run": true,
						"profile": loadRes.ProfilePath,
					})
					return nil
				}
				fmt.Fprintf(stdout, "[OK] 配置校验与装配成功 (--dry-run): %s\n", loadRes.ProfilePath)
				return nil
			}

			// Step 6: Subscribe to EventBus BEFORE calling eng.Start.
			evCh, unsub := eng.Events.Subscribe("")
			defer unsub()

			// Step 7: Start EngineRuntime.
			runCtx, cancelRun := context.WithCancel(context.Background())
			defer cancelRun()

			if err := eng.Start(runCtx); err != nil {
				closeLogWriter()
				code := 1
				suggestion := "请检查监听端口是否被占用或网络连接配置是否正确。"
				if errors.Is(err, config.ErrPrivilegeRequired) {
					code = 3
					suggestion = "当前配置启用了需要系统特权的插件，请使用管理员/Root 权限运行。"
				}
				return failWithCode(code, err.Error(), suggestion, nil)
			}

			shutdownTimeout := loadRes.Root.Runtime.ShutdownTimeout.AsDuration()
			if shutdownTimeout <= 0 {
				shutdownTimeout = 5 * time.Second
			}

			// Step 8: Start AdminIPC when enabled.
			var ipcSrv *adminipc.Server
			ipcAddr := ""
			if loadRes.Root.Runtime.AdminIPC.Enabled {
				ipcSrv, err = adminipc.Start(eng, loadRes.ProfilePath)
				if err != nil {
					stopCtx, cancelStop := context.WithTimeout(context.Background(), shutdownTimeout)
					_ = eng.Stop(stopCtx)
					cancelStop()
					closeLogWriter()
					return failWithCode(1, fmt.Sprintf("start admin ipc: %v", err), "请检查用户配置目录权限或关闭 runtime.admin_ipc.enabled。", nil)
				}
				ipcAddr = ipcSrv.Addr()
			}

			// Step 9: Emit startup status and enter live event loop.
			if opts.format == formatJSON {
				startData := map[string]any{
					"profile": loadRes.ProfilePath,
				}
				if ipcAddr != "" {
					startData["ipc_addr"] = ipcAddr
				}
				_ = writeJSONLine(stdout, engineLifecycleEvent{
					Type: "engine.started",
					Time: time.Now().UTC(),
					Data: startData,
				})
			} else {
				printUpBanner(stdout, loadRes, eng.Snapshot(), logFileDisplay)
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			sigCtx, stopSig := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stopSig()

			exitCode := 0
			var fatalNotice *fatalAuthNotice

		eventLoop:
			for {
				select {
				case <-sigCtx.Done():
					exitCode = 0
					break eventLoop
				case fn := <-fatalAuthCh:
					fatalNotice = &fn
					exitCode = 4
					break eventLoop
				case ev, ok := <-evCh:
					if !ok {
						exitCode = 0
						break eventLoop
					}
					if opts.format == formatJSON {
						_ = writeJSONLine(stdout, ev)
					} else {
						renderTextRuntimeEvent(stdout, ev, eng)
					}
				}
			}

			// Step 10: Graceful shutdown.
			unsub()
			stopCtx, cancelStop := context.WithTimeout(context.Background(), shutdownTimeout)
			if ipcSrv != nil {
				_ = ipcSrv.Close(stopCtx)
			}
			cancelRun()
			_ = eng.Stop(stopCtx)
			cancelStop()

			// Drain any events buffered prior to EventBus.Close().
			for {
				select {
				case ev, ok := <-evCh:
					if !ok {
						goto drained
					}
					if opts.format == formatJSON {
						_ = writeJSONLine(stdout, ev)
					}
				default:
					goto drained
				}
			}
		drained:

			if exitCode == 4 && fatalNotice != nil {
				pubKey := extractNetworkPublicKey(eng, fatalNotice.netID)
				if opts.format == formatJSON {
					data := map[string]any{
						"error":   fatalNotice.err.Error(),
						"network": string(fatalNotice.netID),
					}
					if pubKey != "" {
						data["public_key"] = pubKey
					}
					emitStoppedJSON(4, data)
				} else {
					if pubKey != "" {
						fmt.Fprintf(stderr, "[ERR] 房主拒绝了你的密钥（未授权）。请联系房主确认已添加你的公钥：%s\n", pubKey)
					} else {
						fmt.Fprintln(stderr, "[ERR] 房主拒绝了你的密钥（未授权）。")
					}
					fmt.Fprintln(stderr, "建议: 请将本节点公钥添加到房主配置的 authorized_peers，或确认未被吊销后重试。")
				}
				closeLogWriter()
				return &exitError{code: 4, printed: true}
			}

			if opts.format == formatJSON {
				emitStoppedJSON(0, map[string]any{
					"profile": loadRes.ProfilePath,
				})
			} else {
				fmt.Fprintln(stdout, "已停止运行。")
			}
			closeLogWriter()
			return nil
		},
	}

	cmd.Flags().StringVarP(&profileFlag, "profile", "c", "", "Profile JSONC 文件路径")
	cmd.Flags().StringArrayVarP(&paramFlags, "param", "p", nil, "参数覆盖 (key=value，可重复)")
	cmd.Flags().StringVar(&paramFile, "param-file", "", "参数文件路径 (JSON/JSONC 或 key=value)")
	cmd.Flags().StringVar(&logFileFlag, "log-file", "", "覆盖 runtime.log_file.path 日志文件路径")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "完成加载与全部 Provision 后立即退出，不打开端口")
	return cmd
}

func extractNetworkPublicKey(eng *runtime.EngineRuntime, netID model.NetworkID) string {
	if eng == nil {
		return ""
	}
	if rt, ok := eng.Networks[netID]; ok && rt != nil && rt.Auth != nil {
		if pkp, ok := rt.Auth.(contract.PublicKeyProvider); ok {
			if pk := pkp.PublicKey(); pk != "" {
				return pk
			}
		}
	}
	for _, rt := range eng.Networks {
		if rt != nil && rt.Auth != nil {
			if pkp, ok := rt.Auth.(contract.PublicKeyProvider); ok {
				if pk := pkp.PublicKey(); pk != "" {
					return pk
				}
			}
		}
	}
	return ""
}

func printUpBanner(w io.Writer, loadRes *config.LoadResult, snap runtime.EngineSnapshot, logFileDisplay string) {
	title := loadRes.ProfilePath
	if loadRes.Root.ProfileMeta != nil && loadRes.Root.ProfileMeta.Name != "" {
		title = loadRes.Root.ProfileMeta.Name
	}
	fmt.Fprintf(w, "ConnectWithMe %s — %s\n", Version, title)
	for _, net := range snap.Networks {
		name := net.Local.DisplayName
		if name == "" {
			name = string(net.Local.NodeID)
		}
		if len(snap.Networks) == 1 {
			fmt.Fprintf(w, "[OK] 身份: %s (%s)\n", name, net.Local.NodeID)
		} else {
			fmt.Fprintf(w, "[OK] 身份 [%s]: %s (%s)\n", net.ID, name, net.Local.NodeID)
		}
		for _, ep := range net.LocalEndpoints {
			fmt.Fprintf(w, "[OK] 服务 %s (%s) 已就绪 → %s\n", ep.PluginID, ep.Name, ep.Endpoint.Value)
		}
	}
	if logFileDisplay != "" {
		fmt.Fprintf(w, "按 Ctrl+C 退出。完整日志: %s\n", logFileDisplay)
	} else {
		fmt.Fprintln(w, "按 Ctrl+C 退出。")
	}
}

func renderTextRuntimeEvent(w io.Writer, ev contract.RuntimeEvent, eng *runtime.EngineRuntime) {
	switch ev.Type {
	case contract.EventSessionUp:
		fmt.Fprintf(w, "[OK] 已连接对端 %s (链路 #%d)\n", ev.Peer, ev.LinkID)
	case contract.EventPrimaryChanged:
		if dec, ok := ev.Data.(contract.PathDecision); ok && dec.StreamPrimary != 0 {
			if rtt, loss, found := lookupLinkMetrics(eng, ev.Network, ev.Peer, dec.StreamPrimary); found {
				fmt.Fprintf(w, "[>>] 已切换到更优线路 #%d (延迟 %s, 丢包 %.1f%%)，连接未中断\n",
					dec.StreamPrimary, rtt.Round(time.Millisecond), loss*100)
			} else {
				fmt.Fprintf(w, "[>>] 已切换到更优线路 #%d，连接未中断\n", dec.StreamPrimary)
			}
		}
	case contract.EventSessionOrphaned:
		fmt.Fprintf(w, "[WARN] 与对端 %s 的所有链路暂时中断，正在宽限期内重连…\n", ev.Peer)
	case contract.EventSessionDown:
		fmt.Fprintf(w, "[WARN] 与对端 %s 的会话已关闭\n", ev.Peer)
	case contract.EventServiceCatalog:
		if sd, ok := ev.Data.(model.ServiceDescriptor); ok {
			fmt.Fprintf(w, "[OK] 服务 %s 已同步 (提供方 %s)\n", sd.ServiceID, sd.OwnerNode)
		}
	case contract.EventAuthRejected:
		if are, ok := ev.Data.(contract.AuthRejectedEvent); ok {
			fmt.Fprintf(w, "[WARN] 认证被拒 (%s): %s\n", are.Code, are.Remote.String())
		}
	}
}

func lookupLinkMetrics(eng *runtime.EngineRuntime, netID model.NetworkID, peer model.NodeID, linkID model.LinkID) (time.Duration, float64, bool) {
	if eng == nil {
		return 0, 0, false
	}
	snap := eng.Snapshot()
	for _, n := range snap.Networks {
		if n.ID != netID {
			continue
		}
		for _, s := range n.Sessions {
			if s.Peer.NodeID != peer {
				continue
			}
			for _, l := range s.Links {
				if l.LinkID == linkID {
					return l.SmoothedRTT, l.LossRate, true
				}
			}
		}
	}
	return 0, 0, false
}

func parseSlogLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

type rotatingFileWriter struct {
	mu       sync.Mutex
	path     string
	maxSize  int64
	maxFiles int
	file     *os.File
	size     int64
}

func newRotatingFileWriter(path string, maxSize int64, maxFiles int) (*rotatingFileWriter, error) {
	if maxSize <= 0 {
		maxSize = defaultLogMaxSize
	}
	if maxFiles <= 0 {
		maxFiles = defaultLogMaxFiles
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	return &rotatingFileWriter{
		path:     path,
		maxSize:  maxSize,
		maxFiles: maxFiles,
		file:     f,
		size:     size,
	}, nil
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.maxSize > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxSize {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}

	if w.maxFiles <= 1 {
		_ = os.Remove(w.path)
	} else {
		oldest := fmt.Sprintf("%s.%d", w.path, w.maxFiles-1)
		_ = os.Remove(oldest)
		for i := w.maxFiles - 2; i >= 1; i-- {
			src := fmt.Sprintf("%s.%d", w.path, i)
			dst := fmt.Sprintf("%s.%d", w.path, i+1)
			_ = os.Rename(src, dst)
		}
		_ = os.Rename(w.path, fmt.Sprintf("%s.1", w.path))
	}

	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	w.file = f
	w.size = 0
	return nil
}

func (w *rotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

type fanoutSlogHandler struct {
	handlers []slog.Handler
}

func newFanoutSlogHandler(handlers ...slog.Handler) slog.Handler {
	var list []slog.Handler
	for _, h := range handlers {
		if h != nil {
			list = append(list, h)
		}
	}
	return &fanoutSlogHandler{handlers: list}
}

func (f *fanoutSlogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range f.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (f *fanoutSlogHandler) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range f.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (f *fanoutSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return &fanoutSlogHandler{handlers: next}
}

func (f *fanoutSlogHandler) WithGroup(name string) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return &fanoutSlogHandler{handlers: next}
}
