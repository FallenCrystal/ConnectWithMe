package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"ConnectWithMe/core/config"
	"github.com/spf13/cobra"
)

func init() {
	// Disable Cobra's Windows explorer-launch check (inconshreveable/mousetrap),
	// which enumerates all OS processes via CreateToolhelp32Snapshot on every run
	// and frequently triggers antivirus behavioral heuristics.
	cobra.MousetrapHelpText = ""
}

// Version is the CLI version string, overridable via -ldflags "-X ConnectWithMe/cmd/cwm/commands.Version=...".
var Version = "0.1.0"

const (
	defaultAppUse   = "cwm"
	defaultAppShort = "ConnectWithMe — 微内核、全插件化、跨平台、免提权组网工具"

	formatText = "text"
	formatJSON = "json"
)

// AppOptions customizes branding and extra subcommands for external CLI binaries built on ConnectWithMe.
type AppOptions struct {
	Use           string           // Default "cwm"
	Short         string           // Default ConnectWithMe summary
	Version       string           // Default commands.Version
	ExtraCommands []*cobra.Command // Optional additional subcommands
}

func (a AppOptions) normalized() AppOptions {
	if a.Use == "" {
		a.Use = defaultAppUse
	}
	if a.Short == "" {
		a.Short = defaultAppShort
	}
	if a.Version == "" {
		a.Version = Version
	}
	return a
}

type rootOptions struct {
	format   string
	logLevel string
	appUse   string
	version  string
}

func (o *rootOptions) effectiveVersion() string {
	if o != nil && o.version != "" {
		return o.version
	}
	return Version
}

type exitError struct {
	code    int
	err     error
	printed bool
}

func (e *exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit code %d", e.code)
}

func (e *exitError) Unwrap() error {
	return e.err
}

// Execute runs the cwm CLI using os.Args and returns the process exit code (0-4).
func Execute() int {
	return ExecuteArgs(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
}

// ExecuteArgs executes the cwm CLI with explicit arguments and I/O streams.
func ExecuteArgs(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return ExecuteArgsContext(context.Background(), args, stdin, stdout, stderr)
}

// ExecuteArgsContext executes the cwm CLI with an explicit context, arguments, and I/O streams.
func ExecuteArgsContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return executeWithOptionsContext(ctx, AppOptions{}, args, stdin, stdout, stderr)
}

// ExecuteWithOptions executes a customized ConnectWithMe CLI binary with explicit arguments and I/O streams.
func ExecuteWithOptions(app AppOptions, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return executeWithOptionsContext(context.Background(), app, args, stdin, stdout, stderr)
}

func executeWithOptionsContext(ctx context.Context, app AppOptions, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := NewRootCommand(app, stdin, stdout, stderr)
	cmd.SetArgs(args)

	if err := cmd.ExecuteContext(ctx); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			if !ee.printed && ee.err != nil {
				fmt.Fprintln(stderr, ee.err)
			}
			return ee.code
		}
		// Any Cobra flag/arg/unknown-command error maps to exit code 2 (06 §1.1).
		fmt.Fprintln(stderr, err)
		return 2
	}
	return 0
}

// NewRootCommand constructs the root Cobra command with customizable branding and extra subcommands.
func NewRootCommand(app AppOptions, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	norm := app.normalized()
	opts := &rootOptions{
		format:  formatText,
		appUse:  norm.Use,
		version: norm.Version,
	}
	root := newRootCmd(norm, opts, stdin, stdout, stderr)
	if len(norm.ExtraCommands) > 0 {
		root.AddCommand(norm.ExtraCommands...)
	}
	return root
}

func newRootCmd(app AppOptions, opts *rootOptions, stdin io.Reader, stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           app.Use,
		Short:         app.Short,
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.ArbitraryArgs,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// Skip flag validation for "tool" when "--format" is parsed manually inside tool.go
			// only if root didn't fail; still validate root-parsed flags here.
			if err := validateFormat(opts.format); err != nil {
				return &exitError{code: 2, err: err}
			}
			if err := validateLogLevel(opts.logLevel); err != nil {
				return &exitError{code: 2, err: err}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &exitError{
					code: 2,
					err:  fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath()),
				}
			}
			printConciseUsage(stderr, app.Use)
			return &exitError{code: 2, printed: true}
		},
	}

	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)

	root.PersistentFlags().StringVar(&opts.format, "format", formatText, "输出格式 (text|json)")
	root.PersistentFlags().StringVar(&opts.logLevel, "log-level", "", "覆盖控制台日志级别 (debug|info|warn|error)")

	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return &exitError{code: 2, err: err}
	})

	root.AddCommand(
		newUpCmd(opts),
		newValidateCmd(opts),
		newSchemaCmd(opts),
		newPluginsCmd(opts),
		newTemplateCmd(opts),
		newBundleCmd(opts),
		newToolCmd(opts),
		newStatusCmd(opts),
		newReloadCmd(opts),
		newVersionCmd(opts),
	)

	return root
}

func printConciseUsage(w io.Writer, use string) {
	if use == "" {
		use = defaultAppUse
	}
	fmt.Fprintf(w, "用法: %s <command> [flags]\n", use)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "常用命令:")
	fmt.Fprintln(w, "  up         启动节点并驻留运行 (别名: run; 必须显式指定 --profile)")
	fmt.Fprintln(w, "  validate   静态校验 JSONC profile 配置")
	fmt.Fprintln(w, "  schema     导出 Draft 2020-12 JSON Schema")
	fmt.Fprintln(w, "  plugins    列出内置插件")
	fmt.Fprintln(w, "  template   列出、查看或初始化内置配置模板")
	fmt.Fprintln(w, "  bundle     生成面向普通用户的跨平台发放包")
	fmt.Fprintln(w, "  tool       调用插件离线工具 (如 auth.noise keygen/authorize)")
	fmt.Fprintln(w, "  status     查询本机正在运行的 cwm 实例状态")
	fmt.Fprintln(w, "  reload     向正在运行的 cwm 实例触发配置热重载")
	fmt.Fprintln(w, "  version    输出版本与构建信息")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "使用 \"%s <command> --help\" 查看子命令详细参数。\n", use)
}

func validateFormat(format string) error {
	switch format {
	case formatText, formatJSON:
		return nil
	default:
		return fmt.Errorf("invalid --format %q (must be \"text\" or \"json\")", format)
	}
}

func validateLogLevel(level string) error {
	switch level {
	case "", "debug", "info", "warn", "error":
		return nil
	default:
		return fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", level)
	}
}

func resolveProfileArg(profileFlag string, args []string) (string, error) {
	if profileFlag != "" && len(args) > 0 {
		return "", errors.New("cannot specify both --profile and a positional profile path")
	}
	if profileFlag != "" {
		return profileFlag, nil
	}
	if len(args) == 1 {
		return args[0], nil
	}
	if len(args) > 1 {
		return "", fmt.Errorf("expected at most 1 profile path argument, got %d", len(args))
	}
	return "", errors.New("profile path is required (--profile <path> or positional <path>)")
}

func parseParamAssignments(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --param %q (expected key=value)", item)
		}
		out[k] = v
	}
	return out, nil
}

func diagnosticsOrFallback(err error, profilePath string) []config.Diagnostic {
	diags := config.ExtractDiagnostics(err)
	if len(diags) > 0 {
		return diags
	}
	file := profilePath
	if file != "" {
		if abs, absErr := filepath.Abs(file); absErr == nil {
			file = abs
		}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return []config.Diagnostic{
		{
			Stage:   config.StageSemantic,
			File:    file,
			Message: msg,
		},
	}
}

func writeIndentedJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}
