package commands

import (
	"fmt"
	"io"
	"os"
	"strings"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"github.com/spf13/cobra"
)

type toolListItem struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
	Usage   string `json:"usage"`
}

func newToolCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:                "tool <plugin_type> [subcommand] [args...]",
		Short:              "调用插件提供的离线工具",
		DisableFlagParsing: true,
		Args:               cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, rest, err := parseToolFormat(opts.format, args)
			if err != nil {
				return &exitError{code: 2, err: err}
			}
			if err := validateFormat(format); err != nil {
				return &exitError{code: 2, err: err}
			}

			emitErr := func(code int, msg string) error {
				if format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": msg})
					return &exitError{code: code, printed: true}
				}
				return &exitError{code: code, err: fmt.Errorf("%s", msg)}
			}

			if len(rest) == 0 {
				printToolUsage(cmd.ErrOrStderr())
				return &exitError{code: 2, printed: true}
			}
			if rest[0] == "--help" || rest[0] == "-h" {
				printToolUsage(cmd.OutOrStdout())
				return nil
			}

			pluginType := rest[0]
			spec, ok := registry.Default().Lookup(pluginType)
			if !ok {
				return emitErr(2, fmt.Sprintf("unknown plugin type %q", pluginType))
			}

			if len(rest) == 1 || rest[1] == "--help" || rest[1] == "-h" {
				items := make([]toolListItem, 0, len(spec.Tools))
				for _, t := range spec.Tools {
					items = append(items, toolListItem{
						Name:    t.Name,
						Summary: t.Summary,
						Usage:   t.Usage,
					})
				}
				if format == formatJSON {
					if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{
						"plugin": spec.Type,
						"tools":  items,
					}); err != nil {
						return &exitError{code: 1, err: err}
					}
					return nil
				}
				out := cmd.OutOrStdout()
				if len(items) == 0 {
					fmt.Fprintf(out, "Plugin %s provides no offline tools.\n", spec.Type)
					return nil
				}
				fmt.Fprintf(out, "Tools for %s:\n", spec.Type)
				for _, item := range items {
					fmt.Fprintf(out, "  %-14s %s\n", item.Name, item.Summary)
					if item.Usage != "" {
						fmt.Fprintf(out, "    usage: %s\n", item.Usage)
					}
				}
				return nil
			}

			subName := rest[1]
			subArgs := rest[2:]
			var matched *contract.ToolSpec
			for i := range spec.Tools {
				if spec.Tools[i].Name == subName {
					matched = &spec.Tools[i]
					break
				}
			}
			if matched == nil || matched.Run == nil {
				return emitErr(2, fmt.Sprintf("unknown tool %q for plugin %q", subName, spec.Type))
			}

			wd, _ := os.Getwd()
			tc := contract.ToolContext{
				Stdin:      cmd.InOrStdin(),
				Stdout:     cmd.OutOrStdout(),
				Stderr:     cmd.ErrOrStderr(),
				JSON:       format == formatJSON,
				WorkDir:    wd,
				PatchJSONC: config.PatchJSONC,
			}
			code := matched.Run(tc, subArgs)
			if code != 0 {
				return &exitError{code: code, printed: true}
			}
			return nil
		},
	}
}

func parseToolFormat(initial string, args []string) (string, []string, error) {
	format := initial
	if format == "" {
		format = formatText
	}
	rest := make([]string, 0, len(args))
	stopScanning := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if stopScanning {
			rest = append(rest, arg)
			continue
		}
		if arg == "--" {
			stopScanning = true
			rest = append(rest, arg)
			continue
		}
		if arg == "--format" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("flag needs an argument: --format")
			}
			format = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(arg, "--format=") {
			format = strings.TrimPrefix(arg, "--format=")
			continue
		}
		rest = append(rest, arg)
	}
	return format, rest, nil
}

func printToolUsage(w io.Writer) {
	fmt.Fprintln(w, "用法:")
	fmt.Fprintln(w, "  cwm tool <plugin_type>                    列出指定插件的离线工具")
	fmt.Fprintln(w, "  cwm tool <plugin_type> <subcommand> [...] 执行插件离线工具")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "示例:")
	fmt.Fprintln(w, "  cwm tool auth.noise")
	fmt.Fprintln(w, "  cwm tool auth.noise keygen --name 玩家B --out ./player_b.cwmkey")
	fmt.Fprintln(w, "  cwm tool auth.noise authorize --profile host.jsonc --name 玩家B --key ./player_b.cwmkey")
}
