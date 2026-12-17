package acceptance_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestSuite7_MultiNetworkIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := t.TempDir()

	// Two independent hosts with distinct keys publishing the SAME ServiceID ("shared-svc").
	host1ID := newNoiseNodeIdentity(t, "s7-host1", true)
	host2ID := newNoiseNodeIdentity(t, "s7-host2", true)
	cli1ID := newNoiseNodeIdentity(t, "s7-cli1", false)
	cli2ID := newNoiseNodeIdentity(t, "s7-cli2", false)

	host1TCPAddr := allocFreeTCPAddr(t)
	host2TCPAddr := allocFreeTCPAddr(t)

	srv1Addr, stopSrv1 := startTCPCustomServer(t, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("HOST1:"), b...))
	})
	defer stopSrv1()

	srv2Addr, stopSrv2 := startTCPCustomServer(t, func(c net.Conn) {
		b, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("HOST2:"), b...))
	})
	defer stopSrv2()

	host1JSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "host1_net",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, host1ID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cli1ID.Entry) + `]
      }
    },
    "inbounds": [{
      "id": "tcp1",
      "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, host1TCPAddr) + `}}
    }],
    "discovery": [{
      "type": "discovery.static",
      "config": {
        "candidates": [{
          "id": "h1-static",
          "handler_type": "transport.tcp",
          "priority": 100,
          "spec": {"address": ` + mustJSON(t, host1TCPAddr) + `}
        }]
      }
    }],
    "services": [{
      "id": "exp1",
      "service": {
        "type": "service.tcp_export",
        "config": {
          "service_id": "shared-svc",
          "target": ` + mustJSON(t, srv1Addr) + `,
          "metadata": {"cluster": "alpha"}
        }
      }
    }]
  }]
}`

	host2JSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [{
    "id": "host2_net",
    "auth": {
      "type": "auth.noise",
      "config": {
        "key_file": ` + mustJSON(t, host2ID.KeyPath) + `,
        "authorized_peers": [` + mustJSON(t, cli2ID.Entry) + `]
      }
    },
    "inbounds": [{
      "id": "tcp2",
      "transport": {"type": "transport.tcp", "config": {"listen": ` + mustJSON(t, host2TCPAddr) + `}}
    }],
    "discovery": [{
      "type": "discovery.static",
      "config": {
        "candidates": [{
          "id": "h2-static",
          "handler_type": "transport.tcp",
          "priority": 100,
          "spec": {"address": ` + mustJSON(t, host2TCPAddr) + `}
        }]
      }
    }],
    "services": [{
      "id": "exp2",
      "service": {
        "type": "service.tcp_export",
        "config": {
          "service_id": "shared-svc",
          "target": ` + mustJSON(t, srv2Addr) + `,
          "metadata": {"cluster": "beta"}
        }
      }
    }]
  }]
}`

	// Single EngineRuntime running 2 isolated networks[] connecting to Host1 and Host2 respectively.
	clientMultiNetJSONC := `{
  "schema_version": "cwm.config/v1",
  "kind": "profile",
  "networks": [
    {
      "id": "net_alpha",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": ` + mustJSON(t, cli1ID.KeyPath) + `,
          "trusted_hosts": [` + mustJSON(t, host1ID.Entry) + `]
        }
      },
      "upstreams": [{
        "id": "u1",
        "target_node": ` + mustJSON(t, string(host1ID.NodeID)) + `,
        "bootstrap_candidates": [{
          "id": "b1",
          "handler_type": "transport.tcp",
          "priority": 100,
          "spec": {"address": ` + mustJSON(t, host1TCPAddr) + `}
        }]
      }],
      "services": [{
        "id": "imp1",
        "service": {
          "type": "service.tcp_import",
          "config": {"service_id": "shared-svc", "listen": "127.0.0.1:0", "wait_for_catalog": true}
        }
      }]
    },
    {
      "id": "net_beta",
      "auth": {
        "type": "auth.noise",
        "config": {
          "key_file": ` + mustJSON(t, cli2ID.KeyPath) + `,
          "trusted_hosts": [` + mustJSON(t, host2ID.Entry) + `]
        }
      },
      "upstreams": [{
        "id": "u2",
        "target_node": ` + mustJSON(t, string(host2ID.NodeID)) + `,
        "bootstrap_candidates": [{
          "id": "b2",
          "handler_type": "transport.tcp",
          "priority": 100,
          "spec": {"address": ` + mustJSON(t, host2TCPAddr) + `}
        }]
      }],
      "services": [{
        "id": "imp2",
        "service": {
          "type": "service.tcp_import",
          "config": {"service_id": "shared-svc", "listen": "127.0.0.1:0", "wait_for_catalog": true}
        }
      }]
    }
  ]
}`

	h1Eng, _ := loadEngineFromJSONC(t, dir, "h1.jsonc", host1JSONC)
	h2Eng, _ := loadEngineFromJSONC(t, dir, "h2.jsonc", host2JSONC)
	cliEng, _ := loadEngineFromJSONC(t, dir, "cli.jsonc", clientMultiNetJSONC)

	startEngine(t, ctx, h1Eng)
	startEngine(t, ctx, h2Eng)
	startEngine(t, ctx, cliEng)

	rtAlpha := cliEng.Networks["net_alpha"]
	rtBeta := cliEng.Networks["net_beta"]

	waitSessionActive(t, ctx, rtAlpha, host1ID.NodeID)
	waitSessionActive(t, ctx, rtBeta, host2ID.NodeID)
	svcAlpha := waitCatalogService(t, ctx, rtAlpha, "shared-svc", host1ID.NodeID)
	svcBeta := waitCatalogService(t, ctx, rtBeta, "shared-svc", host2ID.NodeID)

	if svcAlpha.Metadata["cluster"] != "alpha" || svcBeta.Metadata["cluster"] != "beta" {
		t.Fatalf("unexpected service metadata: alpha=%v beta=%v", svcAlpha.Metadata, svcBeta.Metadata)
	}

	// Verify strict isolation of Sessions, Candidates, and ServiceCatalog across networks.
	if rtAlpha.GetSession(host2ID.NodeID) != nil || len(rtAlpha.Sessions()) != 1 {
		t.Fatalf("net_alpha leaked Host2 session: %+v", rtAlpha.Sessions())
	}
	if rtBeta.GetSession(host1ID.NodeID) != nil || len(rtBeta.Sessions()) != 1 {
		t.Fatalf("net_beta leaked Host1 session: %+v", rtBeta.Sessions())
	}
	if len(rtAlpha.Catalog.Snapshot()) != 1 || rtAlpha.Catalog.Snapshot()[0].OwnerNode != host1ID.NodeID {
		t.Fatalf("net_alpha catalog leaked: %+v", rtAlpha.Catalog.Snapshot())
	}
	if len(rtBeta.Catalog.Snapshot()) != 1 || rtBeta.Catalog.Snapshot()[0].OwnerNode != host2ID.NodeID {
		t.Fatalf("net_beta catalog leaked: %+v", rtBeta.Catalog.Snapshot())
	}
	if len(rtAlpha.Candidates.RemoteCandidates(host2ID.NodeID)) != 0 {
		t.Fatalf("net_alpha candidates leaked Host2")
	}
	if len(rtBeta.Candidates.RemoteCandidates(host1ID.NodeID)) != 0 {
		t.Fatalf("net_beta candidates leaked Host1")
	}

	// Verify traffic on each tcp_import routes strictly to its own isolated Host.
	addrAlpha := waitLocalEndpoint(t, ctx, rtAlpha, "listen")
	addrBeta := waitLocalEndpoint(t, ctx, rtBeta, "listen")

	checkRoute := func(addr, send, want string) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("Dial(%s): %v", addr, err)
		}
		defer c.Close()
		_, _ = c.Write([]byte(send))
		_ = c.(*net.TCPConn).CloseWrite()
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", addr, err)
		}
		if string(got) != want {
			t.Fatalf("route(%s) = %q, want %q", addr, string(got), want)
		}
	}

	checkRoute(addrAlpha, "ping1", "HOST1:ping1")
	checkRoute(addrBeta, "ping2", "HOST2:ping2")
}
