package acceptance_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/runtime"

	_ "ConnectWithMe/plugins/auth/noise"
	_ "ConnectWithMe/plugins/codec/framedelimiter"
	_ "ConnectWithMe/plugins/codec/passthrough"
	_ "ConnectWithMe/plugins/discovery/hostrelay"
	_ "ConnectWithMe/plugins/discovery/reflexive"
	_ "ConnectWithMe/plugins/discovery/static"
	_ "ConnectWithMe/plugins/mux/multipath"
	_ "ConnectWithMe/plugins/outbound/direct"
	_ "ConnectWithMe/plugins/path/hysteresis"
	_ "ConnectWithMe/plugins/service/tcpforward"
	_ "ConnectWithMe/plugins/service/udpforward"
	_ "ConnectWithMe/plugins/transport/loopback"
	_ "ConnectWithMe/plugins/transport/tcp"
	_ "ConnectWithMe/plugins/transport/udp"
	_ "ConnectWithMe/plugins/transport/ws"
)

func loadEngineFromJSONC(t *testing.T, dir, filename, jsoncText string, opts ...runtime.EngineOption) (*runtime.EngineRuntime, string) {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, []byte(jsoncText), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	loadRes, err := config.Load(config.LoadOptions{
		ProfilePath: path,
		Registry:    registry.Default(),
	})
	if err != nil {
		t.Fatalf("config.Load(%s): %v", path, err)
	}
	eng, err := runtime.NewEngine(loadRes, registry.Default(), opts...)
	if err != nil {
		t.Fatalf("runtime.NewEngine(%s): %v", path, err)
	}
	return eng, path
}

func startEngine(t *testing.T, ctx context.Context, eng *runtime.EngineRuntime) {
	t.Helper()
	if err := eng.Start(ctx); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = eng.Stop(stopCtx)
	})
}

func waitLocalEndpoint(t *testing.T, ctx context.Context, rt *runtime.NetworkRuntime, name string) string {
	t.Helper()
	for {
		snap := rt.Snapshot()
		for _, ep := range snap.LocalEndpoints {
			if ep.Name == name && ep.Endpoint.Value != "" {
				return ep.Endpoint.Value
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for local endpoint %q on network %q", name, rt.ID)
			return ""
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func waitSessionActive(t *testing.T, ctx context.Context, rt *runtime.NetworkRuntime, peer model.NodeID) contract.SessionInfo {
	t.Helper()
	for {
		for _, s := range rt.Sessions() {
			if s.Peer.NodeID == peer && s.State == contract.SessionActive {
				return s
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for active session with %s on network %q", peer, rt.ID)
			return contract.SessionInfo{}
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func waitCatalogService(t *testing.T, ctx context.Context, rt *runtime.NetworkRuntime, svcID model.ServiceID, owner model.NodeID) model.ServiceDescriptor {
	t.Helper()
	for {
		for _, d := range rt.Catalog.Snapshot() {
			if d.ServiceID == svcID && (owner == "" || d.OwnerNode == owner) {
				return d
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for service %q (owner=%s) in catalog of %q", svcID, owner, rt.ID)
			return model.ServiceDescriptor{}
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func allocFreeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreeTCPAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func allocFreeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocFreeUDPAddr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startTCPEchoServer listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startTCPCustomServer(t *testing.T, handler func(net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startTCPCustomServer listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}
