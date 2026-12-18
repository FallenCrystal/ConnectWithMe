package commands

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"ConnectWithMe/cmd/cwm/adminipc"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"github.com/spf13/cobra"
)

type instanceSummary struct {
	PID       int       `json:"pid"`
	Addr      string    `json:"addr"`
	Profile   string    `json:"profile"`
	StartedAt time.Time `json:"started_at"`
}

func summarizeInstances(instances []adminipc.InstanceRecord) []instanceSummary {
	out := make([]instanceSummary, 0, len(instances))
	for _, inst := range instances {
		out = append(out, instanceSummary{
			PID:       inst.PID,
			Addr:      inst.Addr,
			Profile:   inst.Profile,
			StartedAt: inst.StartedAt,
		})
	}
	return out
}

func newStatusCmd(opts *rootOptions) *cobra.Command {
	var pidFlag int

	cmd := &cobra.Command{
		Use:   "status",
		Short: "查询本机正在运行的 cwm 实例状态",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			instances, err := adminipc.DiscoverInstances()
			if err != nil {
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": err.Error()})
					return &exitError{code: 1, printed: true}
				}
				return &exitError{code: 1, err: err}
			}
			if instances == nil {
				instances = []adminipc.InstanceRecord{}
			}

			var target *adminipc.InstanceRecord
			if pidFlag > 0 {
				for i := range instances {
					if instances[i].PID == pidFlag {
						target = &instances[i]
						break
					}
				}
				if target == nil {
					msg := fmt.Sprintf("instance with pid %d not found", pidFlag)
					if opts.format == formatJSON {
						_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]any{
							"error":     msg,
							"instances": summarizeInstances(instances),
						})
						return &exitError{code: 2, printed: true}
					}
					return &exitError{code: 2, err: fmt.Errorf("%s", msg)}
				}
			} else {
				switch len(instances) {
				case 0:
					if opts.format == formatJSON {
						if err := writeIndentedJSON(cmd.OutOrStdout(), map[string]any{
							"instances": []instanceSummary{},
						}); err != nil {
							return &exitError{code: 1, err: err}
						}
						return nil
					}
					fmt.Fprintln(cmd.OutOrStdout(), "No running cwm instances found.")
					return nil
				case 1:
					target = &instances[0]
				default:
					msg := "multiple running instances found; specify --pid"
					if opts.format == formatJSON {
						_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]any{
							"error":     msg,
							"instances": summarizeInstances(instances),
						})
						return &exitError{code: 2, printed: true}
					}
					errOut := cmd.ErrOrStderr()
					fmt.Fprintln(errOut, msg+":")
					for _, inst := range instances {
						fmt.Fprintf(errOut, "  PID %-7d addr=%s started=%s profile=%s\n",
							inst.PID, inst.Addr, inst.StartedAt.Format(time.RFC3339), inst.Profile)
					}
					return &exitError{code: 2, printed: true}
				}
			}

			snap, raw, err := adminipc.FetchStatus(cmd.Context(), *target)
			if err != nil {
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), map[string]string{"error": err.Error()})
					return &exitError{code: 1, printed: true}
				}
				return &exitError{code: 1, err: err}
			}

			if opts.format == formatJSON {
				var buf bytes.Buffer
				if err := json.Indent(&buf, raw, "", "  "); err != nil {
					if err := writeIndentedJSON(cmd.OutOrStdout(), snap); err != nil {
						return &exitError{code: 1, err: err}
					}
					return nil
				}
				buf.WriteByte('\n')
				_, _ = cmd.OutOrStdout().Write(buf.Bytes())
				return nil
			}

			renderStatusText(cmd.OutOrStdout(), *target, snap)
			return nil
		},
	}

	cmd.Flags().IntVar(&pidFlag, "pid", 0, "指定目标实例 PID（多实例时必填）")
	return cmd
}

func renderStatusText(w io.Writer, inst adminipc.InstanceRecord, snap *adminipc.StatusSnapshot) {
	fmt.Fprintf(w, "ConnectWithMe %s (PID %d, IPC %s)\n", snap.Version, inst.PID, inst.Addr)
	fmt.Fprintf(w, "Profile:    %s\n", snap.Profile)
	if !snap.StartedAt.IsZero() {
		fmt.Fprintf(w, "StartedAt:  %s\n", snap.StartedAt.Format(time.RFC3339))
	}
	for _, net := range snap.Networks {
		fmt.Fprintln(w)
		localName := string(net.Local.NodeID)
		if net.Local.DisplayName != "" {
			localName = fmt.Sprintf("%s (%s)", net.Local.DisplayName, net.Local.NodeID)
		}
		fmt.Fprintf(w, "Network [%s] Local: %s\n", net.ID, localName)

		if len(net.LocalEndpoints) > 0 {
			fmt.Fprintln(w, "  LocalEndpoints:")
			for _, ep := range net.LocalEndpoints {
				fmt.Fprintf(w, "    - %s.%s -> %s\n", ep.PluginID, ep.Name, ep.Endpoint.String())
			}
		}

		if len(net.Catalog) > 0 {
			fmt.Fprintln(w, "  Catalog:")
			for _, svc := range net.Catalog {
				fmt.Fprintf(w, "    - %s (owner=%s, kind=%s, delivery=%s)\n",
					svc.ServiceID, svc.OwnerNode, svc.Kind, svc.Delivery)
			}
		}

		if len(net.Sessions) == 0 {
			fmt.Fprintln(w, "  Sessions: (none)")
			continue
		}
		fmt.Fprintln(w, "  Sessions:")
		for _, sess := range net.Sessions {
			peerLabel := string(sess.Peer.NodeID)
			if sess.Peer.DisplayName != "" {
				peerLabel = fmt.Sprintf("%s (%s)", sess.Peer.DisplayName, sess.Peer.NodeID)
			}
			fmt.Fprintf(w, "    * Peer: %s  SessionID=%s  State=%s\n",
				peerLabel, sess.SessionID.String(), formatSessionState(sess.State))
			fmt.Fprintf(w, "      Paths: StreamPrimary=%s  DatagramPrimary=%s  Standby=%s\n",
				formatLinkID(sess.StreamPrimary), formatLinkID(sess.DatagramPrimary), formatLinkIDSlice(sess.Standby))
			for _, link := range sess.Links {
				transport := ""
				effRemote := ""
				if link.Meta != nil {
					transport = link.Meta.EffectiveRemote.Transport
					if transport == "" {
						transport = link.Meta.Local.Transport
					}
					effRemote = link.Meta.EffectiveRemote.String()
				}
				if transport == "" {
					transport = "-"
				}
				if effRemote == "" {
					effRemote = "-"
				}
				fmt.Fprintf(w, "        - Link #%d [%s] transport=%s remote=%s srtt=%s jitter=%s loss=%.2f%% score=%.1f\n",
					link.LinkID, formatLinkState(link.State), transport, effRemote,
					link.SmoothedRTT.Round(time.Millisecond), link.RTTJitter.Round(time.Millisecond),
					link.LossRate*100, link.Score)
			}
		}
	}
}

func formatSessionState(st contract.SessionState) string {
	switch st {
	case contract.SessionEstablishing:
		return "establishing"
	case contract.SessionActive:
		return "active"
	case contract.SessionOrphaned:
		return "orphaned"
	case contract.SessionClosed:
		return "closed"
	default:
		return fmt.Sprintf("unknown(%d)", st)
	}
}

func formatLinkState(st contract.LinkState) string {
	switch st {
	case contract.LinkWarmingUp:
		return "warming_up"
	case contract.LinkActive:
		return "active"
	case contract.LinkSuspect:
		return "suspect"
	case contract.LinkDraining:
		return "draining"
	case contract.LinkDead:
		return "dead"
	default:
		return fmt.Sprintf("unknown(%d)", st)
	}
}

func formatLinkID(id model.LinkID) string {
	if id == 0 {
		return "-"
	}
	return fmt.Sprintf("#%d", id)
}

func formatLinkIDSlice(ids []model.LinkID) string {
	if len(ids) == 0 {
		return "[]"
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("#%d", id)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
