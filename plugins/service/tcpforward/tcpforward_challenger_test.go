package tcpforward_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/service/tcpforward"
)

func TestChallenger_TCPForward_HalfCloseRemoteSendsAfterLocalEOF(t *testing.T) {
	// Target TCP server reads until EOF (local client CloseWrite), then sends remaining bytes and closes.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()

		req, err := io.ReadAll(conn)
		if err != nil {
			serverErr <- err
			return
		}
		if !bytes.Equal(req, []byte("client-part1|client-part2")) {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		// Send remaining bytes AFTER client sent EOF (CloseWrite)!
		if _, err := conn.Write([]byte("server-tail-1|")); err != nil {
			serverErr <- err
			return
		}
		time.Sleep(30 * time.Millisecond)
		if _, err := conn.Write([]byte("server-tail-2")); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()
	hostA, hostB, cleanup := setupMuxPair(t, catA, catB)
	defer cleanup()

	exp := tcpforward.NewExport()
	if err := exp.Provision(contract.ProvisionContext{InstanceID: "exp"}, &tcpforward.ExportConfig{
		ServiceID:   "halfclose-svc",
		Target:      targetLn.Addr().String(),
		DialTimeout: schema.Duration(2 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	exp.BindNetworkHost(hostA)
	if err := exp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer exp.Stop(context.Background())

	desc, ok := catA.Lookup(hostA.Local().NodeID, "halfclose-svc")
	if !ok {
		t.Fatal("missing exported service")
	}
	catB.Upsert(desc)

	imp := tcpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "imp"}, &tcpforward.ImportConfig{
		ServiceID:      "halfclose-svc",
		Listen:         "127.0.0.1:0",
		WaitForCatalog: true,
	}); err != nil {
		t.Fatal(err)
	}
	imp.BindNetworkHost(hostB)
	if err := imp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer imp.Stop(context.Background())

	conn, err := net.Dial("tcp", imp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("client-part1|client-part2")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll after local CloseWrite: %v", err)
	}
	if string(resp) != "server-tail-1|server-tail-2" {
		t.Fatalf("unexpected response after half-close: %q", resp)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestChallenger_TCPForward_ConcurrentConnectionsAndMidTransferStop(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()

	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()
	hostA, hostB, cleanup := setupMuxPair(t, catA, catB)
	defer cleanup()

	exp := tcpforward.NewExport()
	_ = exp.Provision(contract.ProvisionContext{InstanceID: "exp"}, &tcpforward.ExportConfig{
		ServiceID:   "stress-svc",
		Target:      targetLn.Addr().String(),
		DialTimeout: schema.Duration(2 * time.Second),
	})
	exp.BindNetworkHost(hostA)
	if err := exp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	desc, _ := catA.Lookup(hostA.Local().NodeID, "stress-svc")
	catB.Upsert(desc)

	imp := tcpforward.NewImport()
	_ = imp.Provision(contract.ProvisionContext{InstanceID: "imp"}, &tcpforward.ImportConfig{
		ServiceID:      "stress-svc",
		Listen:         "127.0.0.1:0",
		WaitForCatalog: true,
	})
	imp.BindNetworkHost(hostB)
	if err := imp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	addr := imp.Addr().String()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			defer c.Close()
			payload := bytes.Repeat([]byte("Z"), 4096)
			buf := make([]byte, 4096)
			for j := 0; j < 20; j++ {
				if _, err := c.Write(payload); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
			}
		}()
	}

	time.Sleep(35 * time.Millisecond)
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := imp.Stop(stopCtx); err != nil {
		t.Fatalf("imp.Stop mid-transfer: %v", err)
	}
	if err := exp.Stop(stopCtx); err != nil {
		t.Fatalf("exp.Stop mid-transfer: %v", err)
	}
	wg.Wait()
}

// Probe: ExportPlugin.acceptChannel concurrent with Stop() WaitGroup Add/Wait race check.
func TestChallenger_TCPForward_ExportAcceptChannelVsStopRace(t *testing.T) {
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for iter := 0; iter < 100; iter++ {
		cat := runtime.NewServiceCatalog()
		var handler contract.InboundServiceHandler
		h := &captureExportHost{
			catalog: cat,
			onPub: func(fn contract.InboundServiceHandler) {
				handler = fn
			},
		}
		exp := tcpforward.NewExport()
		_ = exp.Provision(contract.ProvisionContext{InstanceID: "exp"}, &tcpforward.ExportConfig{
			ServiceID:   "race-svc",
			Target:      targetLn.Addr().String(),
			DialTimeout: schema.Duration(time.Second),
		})
		exp.BindNetworkHost(h)
		if err := exp.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			handler(context.Background(), &noopResetChannel{})
		}()
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = exp.Stop(ctx)
		}()
		wg.Wait()
	}
}

type captureExportHost struct {
	contract.NetworkHost
	catalog *runtime.ServiceCatalog
	onPub   func(contract.InboundServiceHandler)
}

func (h *captureExportHost) Local() model.PeerIdentity { return model.PeerIdentity{NodeID: "n_exp"} }
func (h *captureExportHost) PublishService(desc model.ServiceDescriptor, codecs []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	if h.onPub != nil {
		h.onPub(handler)
	}
	return func() {}, nil
}

type noopResetChannel struct{}

func (c *noopResetChannel) ID() model.ChannelID            { return 1 }
func (c *noopResetChannel) Spec() contract.ChannelOpenSpec { return contract.ChannelOpenSpec{} }
func (c *noopResetChannel) Peer() model.PeerIdentity     { return model.PeerIdentity{} }
func (c *noopResetChannel) SendEnvelope(context.Context, contract.Envelope) error {
	return contract.ErrClosed
}
func (c *noopResetChannel) RecvEnvelope(context.Context) (contract.Envelope, error) {
	return contract.Envelope{}, io.EOF
}
func (c *noopResetChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrClosed
}
func (c *noopResetChannel) Reset(uint32) error { return nil }
func (c *noopResetChannel) Close() error       { return nil }
