package acceptance_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSuite6_CodecFrameDelimiter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var srvMu sync.Mutex
	var receivedFrames [][]byte

	// Target backend speaks u32be_len binary frames: reads [4B len][payload], echoes back [4B len]["ACK:" + payload].
	targetAddr, stopTarget := startTCPCustomServer(t, func(conn net.Conn) {
		for {
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr[:])
			body := make([]byte, n)
			if _, err := io.ReadFull(conn, body); err != nil {
				return
			}
			srvMu.Lock()
			receivedFrames = append(receivedFrames, append([]byte(nil), body...))
			srvMu.Unlock()

			reply := append([]byte("ACK:"), body...)
			var outHdr [4]byte
			binary.BigEndian.PutUint32(outHdr[:], uint32(len(reply)))
			if _, err := conn.Write(outHdr[:]); err != nil {
				return
			}
			if _, err := conn.Write(reply); err != nil {
				return
			}
		}
	})
	defer stopTarget()

	dir := t.TempDir()
	hostID := newNoiseNodeIdentity(t, "s6-host", true)
	cliID := newNoiseNodeIdentity(t, "s6-cli", false)
	hostTCPAddr := allocFreeTCPAddr(t)

	hostJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s6_host",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, hostID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cliID.Entry) + `]
      }
    },
    "inbounds": [{
      "id": "tcp_in",
      "transport": {
        "type": "transport.tcp",
        "config": {"listen": ` + mustJSON(t, hostTCPAddr) + `, "no_delay": true}
      }
    }],
    "services": [{
      "id": "framed_exp",
      "codecs": [{
        "type": "codec.frame_delimiter",
        "config": {"external_framing": "u32be_len", "max_frame_bytes": 32768}
      }],
      "service": {
        "type": "service.tcp_export",
        "config": {"service_id": "framed-svc", "target": ` + mustJSON(t, targetAddr) + `}
      }
    }]
  }]
}`

	cliJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "s6_cli",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, cliID.KeyPath) + `,
        "trusted_hosts": [` + mustJSON(t, hostID.Entry) + `]
      }
    },
    "upstreams": [{
      "id": "host",
      "target_node": ` + mustJSON(t, string(hostID.NodeID)) + `,
      "bootstrap_candidates": [{
        "id": "tcp1",
        "handler_type": "transport.tcp",
        "priority": 100,
        "spec": {"address": ` + mustJSON(t, hostTCPAddr) + `}
      }]
    }],
    "services": [{
      "id": "framed_imp",
      "codecs": [{
        "type": "codec.frame_delimiter",
        "config": {"external_framing": "line_lf", "max_frame_bytes": 32768}
      }],
      "service": {
        "type": "service.tcp_import",
        "config": {"service_id": "framed-svc", "listen": "127.0.0.1:0", "wait_for_catalog": true}
      }
    }]
  }]
}`

	hostEng, _ := loadEngineFromJSONC(t, dir, "host.jsonc", hostJSONC)
	cliEng, _ := loadEngineFromJSONC(t, dir, "cli.jsonc", cliJSONC)
	startEngine(t, ctx, hostEng)
	startEngine(t, ctx, cliEng)

	cliRT := cliEng.Networks["s6_cli"]
	importAddr := waitLocalEndpoint(t, ctx, cliRT, "listen")

	conn, err := net.Dial("tcp", importAddr)
	if err != nil {
		t.Fatalf("net.Dial tcp_import: %v", err)
	}
	defer conn.Close()

	messages := []string{
		"alpha",
		"beta-with-longer-variable-payload-1234567890",
		"gamma:{\"k\":\"v\"}",
		strings.Repeat("Z", 4096),
	}

	// Send multiple \n-delimited lines (including split/batch writes) and read exact \n-delimited responses.
	for _, msg := range messages {
		if _, err := conn.Write([]byte(msg + "\n")); err != nil {
			t.Fatalf("conn.Write(%q): %v", msg, err)
		}
	}

	reader := bufio.NewReader(conn)
	for i, msg := range messages {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("ReadString[%d]: %v", i, err)
		}
		want := "ACK:" + msg + "\n"
		if line != want {
			t.Fatalf("response[%d] = %q, want %q", i, line, want)
		}
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}

	srvMu.Lock()
	defer srvMu.Unlock()
	if len(receivedFrames) != len(messages) {
		t.Fatalf("target received %d binary frames, want %d", len(receivedFrames), len(messages))
	}
	for i, msg := range messages {
		if string(receivedFrames[i]) != msg {
			t.Fatalf("target binary frame[%d] = %q, want %q", i, string(receivedFrames[i]), msg)
		}
	}
}
