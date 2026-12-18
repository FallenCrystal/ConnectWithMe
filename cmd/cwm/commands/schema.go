package commands

import (
	"fmt"
	"os"
	"path/filepath"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"github.com/spf13/cobra"
)

func newSchemaCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "schema",
		Short: "导出 Draft 2020-12 JSON Schema",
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
	cmd.AddCommand(newSchemaDumpCmd(opts))
	return cmd
}

func newSchemaDumpCmd(opts *rootOptions) *cobra.Command {
	var outDir string
	var pluginType string

	cmd := &cobra.Command{
		Use:   "dump",
		Short: "导出 profile / template JSON Schema 或单个插件的配置 Schema",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			emitErr := func(code int, err error) error {
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": err.Error()})
					return &exitError{code: code, printed: true}
				}
				return &exitError{code: code, err: err}
			}

			if pluginType != "" {
				b, err := config.BuildPluginSchema(registry.Default(), pluginType)
				if err != nil {
					return emitErr(2, err)
				}
				if outDir == "" {
					if _, err := cmd.OutOrStdout().Write(appendNewline(b)); err != nil {
						return emitErr(1, err)
					}
					return nil
				}
				if err := os.MkdirAll(outDir, 0o755); err != nil {
					return emitErr(1, fmt.Errorf("create output directory %s: %w", outDir, err))
				}
				outPath := filepath.Join(outDir, pluginType+".schema.json")
				if err := os.WriteFile(outPath, appendNewline(b), 0o644); err != nil {
					return emitErr(1, fmt.Errorf("write %s: %w", outPath, err))
				}
				if opts.format == formatJSON {
					if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{"files": []string{outPath}}); err != nil {
						return &exitError{code: 1, err: err}
					}
					return nil
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s\n", outPath)
				return nil
			}

			bundle, err := config.BuildSchemaBundle(registry.Default())
			if err != nil {
				return emitErr(1, err)
			}
			editorBytes, err := bundle.EditorJSON()
			if err != nil {
				return emitErr(1, err)
			}
			if outDir == "" {
				if _, err := cmd.OutOrStdout().Write(appendNewline(editorBytes)); err != nil {
					return emitErr(1, err)
				}
				return nil
			}
			tmplBytes, err := bundle.TemplateJSON()
			if err != nil {
				return emitErr(1, err)
			}
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return emitErr(1, fmt.Errorf("create output directory %s: %w", outDir, err))
			}

			editorPath := filepath.Join(outDir, "cwm.schema.json")
			tmplPath := filepath.Join(outDir, "cwm.template.schema.json")
			if err := os.WriteFile(editorPath, appendNewline(editorBytes), 0o644); err != nil {
				return emitErr(1, fmt.Errorf("write %s: %w", editorPath, err))
			}
			if err := os.WriteFile(tmplPath, appendNewline(tmplBytes), 0o644); err != nil {
				return emitErr(1, fmt.Errorf("write %s: %w", tmplPath, err))
			}

			if opts.format == formatJSON {
				if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{"files": []string{editorPath, tmplPath}}); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s\nWrote %s\n", editorPath, tmplPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&outDir, "out", "o", "", "导出目录（写出 cwm.schema.json 与 cwm.template.schema.json）")
	cmd.Flags().StringVar(&pluginType, "plugin", "", "只导出指定插件类型的独立 Schema")
	return cmd
}

func appendNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		return b
	}
	out := make([]byte, len(b)+1)
	copy(out, b)
	out[len(b)] = '\n'
	return out
}
