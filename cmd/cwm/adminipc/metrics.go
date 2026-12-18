package adminipc

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
)

const prometheusContentType = "text/plain; version=0.0.4; charset=utf-8"

var promLabelEscaper = strings.NewReplacer(
	`\`, `\\`,
	`"`, `\"`,
	"\n", `\n`,
)

func escapePromLabelValue(v string) string {
	return promLabelEscaper.Replace(v)
}

func formatPromFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case v == 0:
		return "0"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}

func formatLinkDirection(dir model.LinkDirection) string {
	switch dir {
	case model.DirectionInbound:
		return "inbound"
	case model.DirectionOutbound:
		return "outbound"
	default:
		return "unknown"
	}
}

func linkTransportAndRemote(meta *model.LinkMeta) (transport, direction, remote string) {
	if meta == nil {
		return "unknown", "unknown", ""
	}
	eff := meta.EffectiveRemote()
	transport = eff.Transport
	if transport == "" {
		transport = meta.Local().Transport
	}
	if transport == "" {
		transport = "unknown"
	}
	direction = formatLinkDirection(meta.Direction())
	remote = eff.String()
	return transport, direction, remote
}

type promSessionRow struct {
	network string
	sess    contract.SessionInfo
	labels  string
}

type promLinkRow struct {
	network   string
	peer      string
	link      contract.LinkMetricsSnapshot
	transport string
	direction string
	remote    string
	labels    string
}

type promSocketRow struct {
	network string
	sock    runtime.PacketSocketSnapshot
	labels  string
}

type promServiceStatRow struct {
	labels string
	value  uint64
}

func formatPromLabels(pairs ...string) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(pairs); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(pairs[i])
		b.WriteString(`="`)
		b.WriteString(escapePromLabelValue(pairs[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// FormatPrometheusMetrics renders snap in Prometheus exposition text format (0.0.4).
// All label values are properly escaped and no secret/credential material is emitted.
func FormatPrometheusMetrics(snap runtime.EngineSnapshot) string {
	var b strings.Builder

	// Engine-level info and start timestamp.
	b.WriteString("# HELP cwm_info ConnectWithMe instance version info.\n")
	b.WriteString("# TYPE cwm_info gauge\n")
	fmt.Fprintf(&b, "cwm_info%s 1\n", formatPromLabels("version", snap.Version))

	if !snap.StartedAt.IsZero() {
		b.WriteString("# HELP cwm_start_time_seconds Start time of the ConnectWithMe instance since unix epoch in seconds.\n")
		b.WriteString("# TYPE cwm_start_time_seconds gauge\n")
		fmt.Fprintf(&b, "cwm_start_time_seconds %s\n", formatPromFloat(float64(snap.StartedAt.UnixNano())/1e9))
	}

	nets := slices.Clone(snap.Networks)
	slices.SortFunc(nets, func(a, b runtime.NetworkSnapshot) int {
		return strings.Compare(string(a.ID), string(b.ID))
	})

	var sessions []promSessionRow
	var links []promLinkRow
	var sockets []promSocketRow
	var svcStats []promServiceStatRow

	for _, netSnap := range nets {
		netID := string(netSnap.ID)

		netSessions := slices.Clone(netSnap.Sessions)
		slices.SortFunc(netSessions, func(a, b contract.SessionInfo) int {
			if c := strings.Compare(string(a.Peer.NodeID), string(b.Peer.NodeID)); c != 0 {
				return c
			}
			return strings.Compare(a.SessionID.String(), b.SessionID.String())
		})
		for _, sess := range netSessions {
			peerID := string(sess.Peer.NodeID)
			sessID := sess.SessionID.String()
			sessions = append(sessions, promSessionRow{
				network: netID,
				sess:    sess,
				labels: formatPromLabels(
					"network", netID,
					"peer", peerID,
					"peer_name", sess.Peer.DisplayName,
					"session_id", sessID,
				),
			})

			sessLinks := slices.Clone(sess.Links)
			slices.SortFunc(sessLinks, func(a, b contract.LinkMetricsSnapshot) int {
				if a.LinkID < b.LinkID {
					return -1
				}
				if a.LinkID > b.LinkID {
					return 1
				}
				return 0
			})
			for _, lm := range sessLinks {
				tr, dir, rem := linkTransportAndRemote(lm.Meta)
				lid := strconv.FormatUint(uint64(lm.LinkID), 10)
				links = append(links, promLinkRow{
					network:   netID,
					peer:      peerID,
					link:      lm,
					transport: tr,
					direction: dir,
					remote:    rem,
					labels: formatPromLabels(
						"network", netID,
						"peer", peerID,
						"link_id", lid,
						"transport", tr,
						"direction", dir,
						"remote", rem,
					),
				})
			}
		}

		netSockets := slices.Clone(netSnap.PacketSockets)
		slices.SortFunc(netSockets, func(a, b runtime.PacketSocketSnapshot) int {
			return strings.Compare(a.ID, b.ID)
		})
		for _, ps := range netSockets {
			sockets = append(sockets, promSocketRow{
				network: netID,
				sock:    ps,
				labels: formatPromLabels(
					"network", netID,
					"socket_id", ps.ID,
					"local", ps.Local.String(),
				),
			})
		}

		netSvcStats := slices.Clone(netSnap.ServiceStats)
		slices.SortFunc(netSvcStats, func(a, b runtime.ServiceStatsSnapshot) int {
			if c := strings.Compare(a.PluginID, b.PluginID); c != 0 {
				return c
			}
			return strings.Compare(a.PluginType, b.PluginType)
		})
		for _, ss := range netSvcStats {
			keys := make([]string, 0, len(ss.Stats))
			for k := range ss.Stats {
				if k != "" {
					keys = append(keys, k)
				}
			}
			slices.Sort(keys)
			for _, k := range keys {
				svcStats = append(svcStats, promServiceStatRow{
					labels: formatPromLabels(
						"network", netID,
						"plugin_id", ss.PluginID,
						"plugin_type", ss.PluginType,
						"stat", k,
					),
					value: ss.Stats[k],
				})
			}
		}
	}

	if len(nets) > 0 {
		b.WriteString("# HELP cwm_network_sessions Number of non-closed peer sessions in the network.\n")
		b.WriteString("# TYPE cwm_network_sessions gauge\n")
		for _, n := range nets {
			fmt.Fprintf(&b, "cwm_network_sessions%s %d\n", formatPromLabels("network", string(n.ID)), len(n.Sessions))
		}

		b.WriteString("# HELP cwm_network_catalog_services Number of services in the network catalog.\n")
		b.WriteString("# TYPE cwm_network_catalog_services gauge\n")
		for _, n := range nets {
			fmt.Fprintf(&b, "cwm_network_catalog_services%s %d\n", formatPromLabels("network", string(n.ID)), len(n.Catalog))
		}
	}

	if len(sessions) > 0 {
		b.WriteString("# HELP cwm_session_state Current state of a peer session (always 1 for the active state label).\n")
		b.WriteString("# TYPE cwm_session_state gauge\n")
		for _, row := range sessions {
			stLabels := formatPromLabels(
				"network", row.network,
				"peer", string(row.sess.Peer.NodeID),
				"peer_name", row.sess.Peer.DisplayName,
				"session_id", row.sess.SessionID.String(),
				"state", row.sess.State.String(),
			)
			fmt.Fprintf(&b, "cwm_session_state%s 1\n", stLabels)
		}

		b.WriteString("# HELP cwm_session_links Number of links currently attached to the peer session.\n")
		b.WriteString("# TYPE cwm_session_links gauge\n")
		for _, row := range sessions {
			fmt.Fprintf(&b, "cwm_session_links%s %d\n", row.labels, len(row.sess.Links))
		}

		b.WriteString("# HELP cwm_session_active_channels Number of active business channels in the peer session.\n")
		b.WriteString("# TYPE cwm_session_active_channels gauge\n")
		for _, row := range sessions {
			fmt.Fprintf(&b, "cwm_session_active_channels%s %d\n", row.labels, row.sess.ActiveChannels)
		}

		b.WriteString("# HELP cwm_session_migrations_total Cumulative number of unacked frames migrated across links in the session.\n")
		b.WriteString("# TYPE cwm_session_migrations_total counter\n")
		for _, row := range sessions {
			fmt.Fprintf(&b, "cwm_session_migrations_total%s %d\n", row.labels, row.sess.Migrations)
		}

		b.WriteString("# HELP cwm_session_datagram_drops_total Cumulative number of unreliable datagrams dropped in the session.\n")
		b.WriteString("# TYPE cwm_session_datagram_drops_total counter\n")
		for _, row := range sessions {
			fmt.Fprintf(&b, "cwm_session_datagram_drops_total%s %d\n", row.labels, row.sess.DatagramDrops)
		}
	}

	if len(links) > 0 {
		b.WriteString("# HELP cwm_link_state Current state of a link (always 1 for the active state label).\n")
		b.WriteString("# TYPE cwm_link_state gauge\n")
		for _, row := range links {
			stLabels := formatPromLabels(
				"network", row.network,
				"peer", row.peer,
				"link_id", strconv.FormatUint(uint64(row.link.LinkID), 10),
				"transport", row.transport,
				"direction", row.direction,
				"state", row.link.State.String(),
			)
			fmt.Fprintf(&b, "cwm_link_state%s 1\n", stLabels)
		}

		b.WriteString("# HELP cwm_link_rtt_seconds Smoothed round-trip time of the link in seconds.\n")
		b.WriteString("# TYPE cwm_link_rtt_seconds gauge\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_rtt_seconds%s %s\n", row.labels, formatPromFloat(row.link.SmoothedRTT.Seconds()))
		}

		b.WriteString("# HELP cwm_link_jitter_seconds Smoothed RTT jitter of the link in seconds.\n")
		b.WriteString("# TYPE cwm_link_jitter_seconds gauge\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_jitter_seconds%s %s\n", row.labels, formatPromFloat(row.link.RTTJitter.Seconds()))
		}

		b.WriteString("# HELP cwm_link_loss_ratio Estimated packet loss ratio of the link in [0, 1].\n")
		b.WriteString("# TYPE cwm_link_loss_ratio gauge\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_loss_ratio%s %s\n", row.labels, formatPromFloat(row.link.LossRate))
		}

		b.WriteString("# HELP cwm_link_in_flight_frames Number of unacked migration-layer frames currently in flight on the link.\n")
		b.WriteString("# TYPE cwm_link_in_flight_frames gauge\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_in_flight_frames%s %d\n", row.labels, row.link.InFlightFrames)
		}

		b.WriteString("# HELP cwm_link_score Latest path-policy cost score for the link.\n")
		b.WriteString("# TYPE cwm_link_score gauge\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_score%s %s\n", row.labels, formatPromFloat(row.link.Score))
		}

		b.WriteString("# HELP cwm_link_tx_bytes_total Cumulative L2 frame bytes transmitted on the link.\n")
		b.WriteString("# TYPE cwm_link_tx_bytes_total counter\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_tx_bytes_total%s %d\n", row.labels, row.link.TxBytes)
		}

		b.WriteString("# HELP cwm_link_rx_bytes_total Cumulative L2 frame bytes received on the link.\n")
		b.WriteString("# TYPE cwm_link_rx_bytes_total counter\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_rx_bytes_total%s %d\n", row.labels, row.link.RxBytes)
		}

		b.WriteString("# HELP cwm_link_tx_frames_total Cumulative L2 frames transmitted on the link.\n")
		b.WriteString("# TYPE cwm_link_tx_frames_total counter\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_tx_frames_total%s %d\n", row.labels, row.link.TxFrames)
		}

		b.WriteString("# HELP cwm_link_rx_frames_total Cumulative L2 frames received on the link.\n")
		b.WriteString("# TYPE cwm_link_rx_frames_total counter\n")
		for _, row := range links {
			fmt.Fprintf(&b, "cwm_link_rx_frames_total%s %d\n", row.labels, row.link.RxFrames)
		}
	}

	if len(sockets) > 0 {
		b.WriteString("# HELP cwm_packet_socket_dropped_unmatched_total Cumulative datagrams dropped because no classifier matched on the shared packet socket.\n")
		b.WriteString("# TYPE cwm_packet_socket_dropped_unmatched_total counter\n")
		for _, row := range sockets {
			fmt.Fprintf(&b, "cwm_packet_socket_dropped_unmatched_total%s %d\n", row.labels, row.sock.DroppedUnmatched)
		}

		b.WriteString("# HELP cwm_packet_socket_dropped_overflow_total Cumulative datagrams evicted due to subscriber queue overflow on the shared packet socket.\n")
		b.WriteString("# TYPE cwm_packet_socket_dropped_overflow_total counter\n")
		for _, row := range sockets {
			fmt.Fprintf(&b, "cwm_packet_socket_dropped_overflow_total%s %d\n", row.labels, row.sock.DroppedOverflow)
		}
	}

	if len(svcStats) > 0 {
		b.WriteString("# HELP cwm_service_plugin_stat Numeric counter or gauge reported by a service plugin.\n")
		b.WriteString("# TYPE cwm_service_plugin_stat gauge\n")
		for _, row := range svcStats {
			fmt.Fprintf(&b, "cwm_service_plugin_stat%s %d\n", row.labels, row.value)
		}
	}

	return b.String()
}
