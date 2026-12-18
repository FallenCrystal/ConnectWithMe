package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"ConnectWithMe/cmd/cwm/adminipc"
	"github.com/spf13/cobra"
)

func newReloadCmd(opts *rootOptions) *cobra.Command {
	var pidFlag int

	cmd := &cobra.Command{
		Use:   "reload",
		Short: "向正在运行的 cwm 实例触发配置热重载",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			stdout := cmd.OutOrStdout()
			stderr := cmd.ErrOrStderr()

			target, _, err := discoverAndSelectInstance(pidFlag, false, opts, stdout, stderr)
			if err != nil {
				return err
			}

			resp, raw, err := adminipc.TriggerReload(cmd.Context(), *target)
			if err != nil {
				var httpErr *adminipc.ReloadHTTPError
				exitCode := 1
				if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnprocessableEntity {
					exitCode = 2
				}

				if opts.format == formatJSON {
					if len(raw) > 0 && json.Valid(raw) {
						var buf bytes.Buffer
						if indErr := json.Indent(&buf, raw, "", "  "); indErr == nil {
							buf.WriteByte('\n')
							_, _ = stdout.Write(buf.Bytes())
							return &exitError{code: exitCode, printed: true}
						}
					}
					payload := map[string]any{"error": err.Error()}
					if httpErr != nil && len(httpErr.Diagnostics) > 0 {
						payload["diagnostics"] = httpErr.Diagnostics
					}
					_ = writeIndentedJSON(stdout, payload)
					return &exitError{code: exitCode, printed: true}
				}

				if httpErr != nil && len(httpErr.Diagnostics) > 0 {
					for _, d := range httpErr.Diagnostics {
						fmt.Fprintln(stderr, d.String())
					}
					return &exitError{code: exitCode, printed: true}
				}
				return &exitError{code: exitCode, err: err}
			}

			if opts.format == formatJSON {
				var buf bytes.Buffer
				if err := json.Indent(&buf, raw, "", "  "); err != nil {
					if err := writeIndentedJSON(stdout, resp); err != nil {
						return &exitError{code: 1, err: err}
					}
					return nil
				}
				buf.WriteByte('\n')
				_, _ = stdout.Write(buf.Bytes())
				return nil
			}

			renderReloadText(stdout, *target, resp)
			return nil
		},
	}

	cmd.Flags().IntVar(&pidFlag, "pid", 0, "指定目标实例 PID（多实例时必填）")
	return cmd
}

func renderReloadText(w io.Writer, inst adminipc.InstanceRecord, resp *adminipc.ReloadResponse) {
	s := resp.Summary
	fmt.Fprintf(w, "[OK] 实例 PID %d 配置热重载成功 (generation=%d)\n", inst.PID, s.Generation)
	var parts []string
	if len(s.NetworksAdded) > 0 {
		parts = append(parts, fmt.Sprintf("新增网络: %s", strings.Join(s.NetworksAdded, ", ")))
	}
	if len(s.NetworksRemoved) > 0 {
		parts = append(parts, fmt.Sprintf("移除网络: %s", strings.Join(s.NetworksRemoved, ", ")))
	}
	if len(s.NetworksRestarted) > 0 {
		parts = append(parts, fmt.Sprintf("重启网络: %s", strings.Join(s.NetworksRestarted, ", ")))
	}
	if len(s.NetworksUpdated) > 0 {
		parts = append(parts, fmt.Sprintf("更新网络: %s", strings.Join(s.NetworksUpdated, ", ")))
	}
	if len(s.RevokedPeers) > 0 {
		parts = append(parts, fmt.Sprintf("踢出吊销对端: %d", len(s.RevokedPeers)))
	}
	if s.LogLevelChanged {
		parts = append(parts, "日志级别已更新")
	}
	if len(parts) == 0 {
		fmt.Fprintln(w, "  变更摘要: 无实质变更")
		return
	}
	fmt.Fprintf(w, "  变更摘要: %s\n", strings.Join(parts, " | "))
}
