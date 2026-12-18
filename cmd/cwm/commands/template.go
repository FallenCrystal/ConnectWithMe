package commands

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/templates"
	"github.com/spf13/cobra"
)

type templateListItem struct {
	Name        string `json:"name"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	StarterFile string `json:"starter_file"`
	ParamsCount int    `json:"params_count"`
}

type templateParamOut struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Required    bool     `json:"required"`
	Default     any      `json:"default,omitempty"`
	Secret      bool     `json:"secret,omitempty"`
	Description string   `json:"description,omitempty"`
	Minimum     *float64 `json:"minimum,omitempty"`
	Maximum     *float64 `json:"maximum,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	Enum        []any    `json:"enum,omitempty"`
}

func newTemplateCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "template",
		Short: "管理与检查配置模板",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &exitError{code: 2, err: fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath())}
			}
			cmd.SetOut(cmd.ErrOrStderr())
			_ = cmd.Usage()
			return &exitError{code: 2, printed: true}
		},
	}
	cmd.AddCommand(
		newTemplateListCmd(opts),
		newTemplateInspectCmd(opts),
		newTemplateInitCmd(opts),
	)
	return cmd
}

func newTemplateListCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "列出内嵌 builtin: 模板",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			builtins := templates.ListBuiltinTemplates()
			items := make([]templateListItem, 0, len(builtins))
			for _, b := range builtins {
				params, _ := config.InspectParams("builtin:"+b.Name, templates.FS)
				items = append(items, templateListItem{
					Name:        b.Name,
					Summary:     b.Summary,
					Description: b.Description,
					StarterFile: b.StarterFile,
					ParamsCount: len(params),
				})
			}

			if opts.format == formatJSON {
				if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{"templates": items}); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}

			out := cmd.OutOrStdout()
			for _, item := range items {
				fmt.Fprintf(out, "builtin:%-16s (%d params)  %s\n", item.Name, item.ParamsCount, item.Summary)
				if item.Description != "" {
					fmt.Fprintf(out, "  %s\n", item.Description)
				}
			}
			return nil
		},
	}
}

func newTemplateInspectCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <name-or-file>",
		Short: "查看 template 或 profile 声明的参数",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return &exitError{code: 2, err: fmt.Errorf("expected 1 argument (<name-or-file>), got %d", len(args))}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			target := resolveInspectTarget(args[0])
			kind, meta, params, err := config.InspectTemplateMeta(target, templates.FS)
			if err != nil {
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": err.Error()})
					return &exitError{code: 2, printed: true}
				}
				return &exitError{code: 2, err: err}
			}

			names := make([]string, 0, len(params))
			for k := range params {
				names = append(names, k)
			}
			slices.Sort(names)

			paramList := make([]templateParamOut, 0, len(names))
			for _, name := range names {
				decl := params[name]
				defVal := decl.Default
				if decl.Secret && defVal != nil {
					defVal = "[REDACTED]"
				}
				paramList = append(paramList, templateParamOut{
					Name:        name,
					Type:        decl.Type,
					Required:    decl.Default == nil,
					Default:     defVal,
					Secret:      decl.Secret,
					Description: decl.Description,
					Minimum:     decl.Minimum,
					Maximum:     decl.Maximum,
					Pattern:     decl.Pattern,
					Enum:        decl.Enum,
				})
			}

			if opts.format == formatJSON {
				payload := map[string]any{
					"target": target,
					"kind":   kind,
					"params": paramList,
				}
				if meta != nil {
					payload["profile_meta"] = meta
				}
				if err := writeIndentedJSON(cmd.OutOrStdout(), payload); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Target: %s (kind=%s)\n", target, kind)
			if meta != nil && meta.Name != "" {
				fmt.Fprintf(out, "Name:   %s\n", meta.Name)
			}
			if len(paramList) == 0 {
				fmt.Fprintln(out, "Params: (none)")
				return nil
			}
			fmt.Fprintln(out, "Params:")
			for _, p := range paramList {
				reqStr := "optional"
				if p.Required {
					reqStr = "required"
				}
				defStr := ""
				if !p.Required {
					defStr = fmt.Sprintf(" default=%v", p.Default)
				}
				secStr := ""
				if p.Secret {
					secStr = " [secret]"
				}
				fmt.Fprintf(out, "  - %-18s %-8s (%s%s)%s  %s\n", p.Name, p.Type, reqStr, defStr, secStr, p.Description)
			}
			return nil
		},
	}
}

func resolveInspectTarget(arg string) string {
	if strings.HasPrefix(arg, "builtin:") {
		return arg
	}
	if _, err := os.Stat(arg); err == nil {
		return arg
	}
	for _, info := range templates.ListBuiltinTemplates() {
		if info.Name == arg {
			return "builtin:" + arg
		}
	}
	return arg
}

func newTemplateInitCmd(opts *rootOptions) *cobra.Command {
	var fromFlag string
	var force bool

	cmd := &cobra.Command{
		Use:   "init <out.jsonc>",
		Short: "生成带 $schema 与中文注释的入门 profile",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 1 {
				return &exitError{code: 2, err: fmt.Errorf("expected 1 argument (<out.jsonc>), got %d", len(args))}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			outPath := args[0]
			emitErr := func(code int, err error) error {
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": err.Error()})
					return &exitError{code: code, printed: true}
				}
				return &exitError{code: code, err: err}
			}

			starterBytes, err := templates.StarterProfile(fromFlag)
			if err != nil {
				return emitErr(2, err)
			}

			if _, err := os.Stat(outPath); err == nil && !force {
				return emitErr(2, fmt.Errorf("output file %s already exists (use --force to overwrite)", outPath))
			} else if err != nil && !errors.Is(err, os.ErrNotExist) {
				return emitErr(1, fmt.Errorf("check output file %s: %w", outPath, err))
			}

			outDir := filepath.Dir(outPath)
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return emitErr(1, fmt.Errorf("create directory %s: %w", outDir, err))
			}

			if err := os.WriteFile(outPath, appendNewline(starterBytes), 0o644); err != nil {
				return emitErr(1, fmt.Errorf("write %s: %w", outPath, err))
			}

			editorSchemaPath := filepath.Join(outDir, "cwm.schema.json")
			tmplSchemaPath := filepath.Join(outDir, "cwm.template.schema.json")
			_, errEditor := os.Stat(editorSchemaPath)
			_, errTmpl := os.Stat(tmplSchemaPath)
			needEditor := errors.Is(errEditor, os.ErrNotExist)
			needTmpl := errors.Is(errTmpl, os.ErrNotExist)

			schemasWritten := []string{}
			if needEditor || needTmpl {
				bundle, err := config.BuildSchemaBundle(registry.Default())
				if err != nil {
					return emitErr(1, fmt.Errorf("generate schemas: %w", err))
				}
				if needEditor {
					b, err := bundle.EditorJSON()
					if err != nil {
						return emitErr(1, err)
					}
					if err := os.WriteFile(editorSchemaPath, appendNewline(b), 0o644); err != nil {
						return emitErr(1, fmt.Errorf("write %s: %w", editorSchemaPath, err))
					}
					schemasWritten = append(schemasWritten, editorSchemaPath)
				}
				if needTmpl {
					b, err := bundle.TemplateJSON()
					if err != nil {
						return emitErr(1, err)
					}
					if err := os.WriteFile(tmplSchemaPath, appendNewline(b), 0o644); err != nil {
						return emitErr(1, fmt.Errorf("write %s: %w", tmplSchemaPath, err))
					}
					schemasWritten = append(schemasWritten, tmplSchemaPath)
				}
			}

			if opts.format == formatJSON {
				if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{
					"profile":         outPath,
					"from":            fromFlag,
					"schemas_written": schemasWritten,
				}); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Created profile: %s (from %s)\n", outPath, fromFlag)
			for _, sp := range schemasWritten {
				fmt.Fprintf(cmd.OutOrStdout(), "Wrote schema:    %s\n", sp)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&fromFlag, "from", "builtin:client-basic", "来源内嵌模板 (如 builtin:client-basic)")
	cmd.Flags().BoolVar(&force, "force", false, "允许覆盖已存在的目标文件")
	return cmd
}
