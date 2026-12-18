package commands

import (
	"fmt"
	goruntime "runtime"

	"ConnectWithMe/core/registry"
	"github.com/spf13/cobra"
)

type versionOutput struct {
	Version     string `json:"version"`
	GoVersion   string `json:"go_version"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	PluginCount int    `json:"plugin_count"`
}

func newVersionCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "输出版本号、Go 运行时与内置插件数量",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := versionOutput{
				Version:     opts.effectiveVersion(),
				GoVersion:   goruntime.Version(),
				OS:          goruntime.GOOS,
				Arch:        goruntime.GOARCH,
				PluginCount: len(registry.Default().All()),
			}
			if opts.format == formatJSON {
				if err := writeIndentedJSON(cmd.OutOrStdout(), out); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "ConnectWithMe %s (%s %s/%s, plugins=%d)\n",
				out.Version, out.GoVersion, out.OS, out.Arch, out.PluginCount)
			return nil
		},
	}
}
