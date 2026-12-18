package commands

import (
	"fmt"
	"slices"
	"strings"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"github.com/spf13/cobra"
)

type pluginListItem struct {
	Type              string   `json:"type"`
	Category          string   `json:"category"`
	SlotDefault       bool     `json:"slot_default"`
	RequiresPrivilege bool     `json:"requires_privilege"`
	Summary           string   `json:"summary"`
	Connectors        []string `json:"connectors"`
	Tools             []string `json:"tools"`
}

func newPluginsCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "plugins",
		Short: "查看内置插件信息",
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
	cmd.AddCommand(newPluginsListCmd(opts))
	return cmd
}

func newPluginsListCmd(opts *rootOptions) *cobra.Command {
	var category string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出内置插件",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var specs []contract.PluginSpec
			if category != "" {
				if !slices.Contains(schema.AllCategories, category) {
					msg := fmt.Sprintf("invalid --category %q (valid: %s)", category, strings.Join(schema.AllCategories, ", "))
					if opts.format == formatJSON {
						_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": msg})
						return &exitError{code: 2, printed: true}
					}
					return &exitError{code: 2, err: fmt.Errorf("%s", msg)}
				}
				specs = registry.Default().ByCategory(contract.PluginCategory(category))
			} else {
				specs = registry.Default().All()
			}

			items := make([]pluginListItem, 0, len(specs))
			for _, s := range specs {
				conns := make([]string, 0, len(s.Connectors))
				for _, c := range s.Connectors {
					conns = append(conns, c.HandlerType)
				}
				tools := make([]string, 0, len(s.Tools))
				for _, t := range s.Tools {
					tools = append(tools, t.Name)
				}
				items = append(items, pluginListItem{
					Type:              s.Type,
					Category:          string(s.Category),
					SlotDefault:       s.SlotDefault,
					RequiresPrivilege: s.RequiresPrivilege,
					Summary:           s.Summary,
					Connectors:        conns,
					Tools:             tools,
				})
			}

			if opts.format == formatJSON {
				if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{"plugins": items}); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}

			out := cmd.OutOrStdout()
			if len(items) == 0 {
				fmt.Fprintln(out, "No plugins registered.")
				return nil
			}
			for _, item := range items {
				var badges []string
				if item.SlotDefault {
					badges = append(badges, "default")
				}
				if item.RequiresPrivilege {
					badges = append(badges, "priv")
				}
				badgeStr := ""
				if len(badges) > 0 {
					badgeStr = " [" + strings.Join(badges, ",") + "]"
				}
				fmt.Fprintf(out, "%-28s %-10s%s  %s\n", item.Type, item.Category, badgeStr, item.Summary)
				if len(item.Connectors) > 0 {
					fmt.Fprintf(out, "  connectors: %s\n", strings.Join(item.Connectors, ", "))
				}
				if len(item.Tools) > 0 {
					fmt.Fprintf(out, "  tools:      %s\n", strings.Join(item.Tools, ", "))
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&category, "category", "", "按插件类别过滤 ("+strings.Join(schema.AllCategories, "|")+")")
	return cmd
}
