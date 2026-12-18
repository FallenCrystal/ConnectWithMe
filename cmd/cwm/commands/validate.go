package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/templates"
	"github.com/spf13/cobra"
)

type validateJSONOutput struct {
	Valid    bool                `json:"valid"`
	Errors   []config.Diagnostic `json:"errors"`
	Warnings []config.Diagnostic `json:"warnings"`
	Resolved json.RawMessage     `json:"resolved,omitempty"`
}

func newValidateCmd(opts *rootOptions) *cobra.Command {
	var profileFlag string
	var paramFlags []string
	var paramFile string
	var printResolved bool
	var showSecrets bool

	cmd := &cobra.Command{
		Use:   "validate [-c <profile.jsonc> | <profile.jsonc>]",
		Short: "静态校验 JSONC profile 配置",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 1 {
				return &exitError{code: 2, err: fmt.Errorf("expected at most 1 argument, got %d", len(args))}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			emitValidateErr := func(code int, err error, profilePath string) error {
				diags := diagnosticsOrFallback(err, profilePath)
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), validateJSONOutput{
						Valid:    false,
						Errors:   diags,
						Warnings: []config.Diagnostic{},
					})
					return &exitError{code: code, printed: true}
				}
				for _, d := range diags {
					fmt.Fprintln(cmd.ErrOrStderr(), d.String())
				}
				return &exitError{code: code, printed: true}
			}

			profilePath, err := resolveProfileArg(profileFlag, args)
			if err != nil {
				return emitValidateErr(2, err, "")
			}

			params, err := parseParamAssignments(paramFlags)
			if err != nil {
				return emitValidateErr(2, err, profilePath)
			}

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
				if errors.Is(err, config.ErrPrivilegeRequired) {
					code = 3
				}
				return emitValidateErr(code, err, profilePath)
			}

			warnings := loadRes.Warnings
			if warnings == nil {
				warnings = []config.Diagnostic{}
			}

			var resolvedRaw json.RawMessage
			if printResolved {
				b, err := loadRes.PrintResolved(showSecrets)
				if err != nil {
					return emitValidateErr(1, err, loadRes.ProfilePath)
				}
				resolvedRaw = b
			}

			if opts.format == formatJSON {
				out := validateJSONOutput{
					Valid:    true,
					Errors:   []config.Diagnostic{},
					Warnings: warnings,
					Resolved: resolvedRaw,
				}
				if err := writeIndentedJSON(cmd.OutOrStdout(), out); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}

			for _, w := range warnings {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w.String())
			}
			if printResolved {
				_, _ = cmd.OutOrStdout().Write(appendNewline(resolvedRaw))
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Configuration valid: %s\n", loadRes.ProfilePath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&profileFlag, "profile", "c", "", "Profile JSONC 文件路径")
	cmd.Flags().StringArrayVarP(&paramFlags, "param", "p", nil, "参数覆盖 (key=value，可重复)")
	cmd.Flags().StringVar(&paramFile, "param-file", "", "参数文件路径 (JSON/JSONC 或 key=value)")
	cmd.Flags().BoolVar(&printResolved, "print-resolved", false, "输出合并、插值与物化后的完整 JSON")
	cmd.Flags().BoolVar(&showSecrets, "show-secrets", false, "在 --print-resolved 中显示 SecretString 与 secret 参数明文")
	return cmd
}
