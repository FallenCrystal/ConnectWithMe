package udpforward_test

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/service/udpforward"
)

func TestChallenger_UDPForward_ImportIdleTimeoutVsNewDatagramRace(t *testing.T) {
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()
	hostA, hostB, cleanup := setupMuxPair(t, catA, catB)
	defer cleanup()

	exp := udpforward.NewExport()
	if err := exp.Provision(contract.ProvisionContext{InstanceID: "uexp"}, &udpforward.UDPExportConfig{
		ServiceID:   "udp-race-svc",
		Target:      echoConn.LocalAddr().String(),
		IdleTimeout: schema.Duration(80 * time.Millisecond),
	}); err != nil {
		t.Fatal(err)
	}
	exp.BindNetworkHost(hostA)
	if err := exp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer exp.Stop(context.Background())

	desc, ok := catA.Lookup(hostA.Local().NodeID, "udp-race-svc")
	if !ok {
		t.Fatal("missing udp exported service")
	}
	catB.Upsert(desc)

	imp := udpforward.NewImport()
	if err := imp.Provision(contract.ProvisionContext{InstanceID: "uimp"}, &udpforward.UDPImportConfig{
		ServiceID:      "udp-race-svc",
		Listen:         "127.0.0.1:0",
		IdleTimeout:    schema.Duration(50 * time.Millisecond),
		WaitForCatalog: true,
	}); err != nil {
		t.Fatal(err)
	}
	imp.BindNetworkHost(hostB)
	if err := imp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer imp.Stop(context.Background())

	raddr, err := net.ResolveUDPAddr("udp", imp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// Send packets right around the 50ms idle timeout boundary repeatedly to stress timer vs readLoop race.
	var succeeded atomic.Int32
	for round := 0; round < 10; round++ {
		_, _ = cli.Write([]byte("ping"))
		_ = cli.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 64)
		if n, err := cli.Read(buf); err == nil && string(buf[:n]) == "ping" {
			succeeded.Add(1)
		}
		// Sleep ~48-55ms right on the 50ms idle timeout boundary before next datagram.
		time.Sleep(time.Duration(46+round%8) * time.Millisecond)
	}
	if succeeded.Load() == 0 {
		t.Fatal("expected datagrams across idle timeout boundary to succeed")
	}

	// After a full timeout (>100ms), sending a fresh datagram MUST recover via a new channel.
	time.Sleep(110 * time.Millisecond)
	if _, err := cli.Write([]byte("after-idle")); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, err := cli.Read(buf)
	if err != nil || string(buf[:n]) != "after-idle" {
		t.Fatalf("expected recovery after idle timeout, got n=%d data=%q err=%v", n, buf[:n], err)
	}
}

func TestChallenger_UDPForward_ConcurrentClientsAndMidTransferStop(t *testing.T) {
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	catA := runtime.NewServiceCatalog()
	catB := runtime.NewServiceCatalog()
	hostA, hostB, cleanup := setupMuxPair(t, catA, catB)
	defer cleanup()

	exp := udpforward.NewExport()
	_ = exp.Provision(contract.ProvisionContext{InstanceID: "uexp"}, &udpforward.UDPExportConfig{
		ServiceID:   "udp-stop-svc",
		Target:      echoConn.LocalAddr().String(),
		IdleTimeout: schema.Duration(2 * time.Second),
	})
	exp.BindNetworkHost(hostA)
	if err := exp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	desc, _ := catA.Lookup(hostA.Local().NodeID, "udp-stop-svc")
	catB.Upsert(desc)

	imp := udpforward.NewImport()
	_ = imp.Provision(contract.ProvisionContext{InstanceID: "uimp"}, &udpforward.UDPImportConfig{
		ServiceID:      "udp-stop-svc",
		Listen:         "127.0.0.1:0",
		IdleTimeout:    schema.Duration(2 * time.Second),
		WaitForCatalog: true,
	})
	imp.BindNetworkHost(hostB)
	if err := imp.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	raddr, _ := net.ResolveUDPAddr("udp", imp.Addr().String())
	var wg sync.WaitGroup
	stopSend := make(chan struct{})
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialUDP("udp", nil, raddr)
			if err != nil {
				return
			}
			defer c.Close()
			for j := 0; j < 20; j++ {
				select {
				case <-stopSend:
					return
				default:
				}
				_, _ = c.Write([]byte("pkt"))
				time.Sleep(3 * time.Millisecond)
			}
		}()
	}

	time.Sleep(25 * time.Millisecond)
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := imp.Stop(stopCtx); err != nil {
		t.Fatalf("imp.Stop mid-transfer: %v", err)
	}
	if err := exp.Stop(stopCtx); err != nil {
		t.Fatalf("exp.Stop mid-transfer: %v", err)
	}
	close(stopSend)
	wg.Wait()
}

// Probe: ExportPlugin.acceptChannel concurrent with Stop() WaitGroup Add/Wait race check.
func TestChallenger_UDPForward_ExportAcceptChannelVsStopRace(t *testing.T) {
	for iter := 0; iter < 100; iter++ {
		var handler contract.InboundServiceHandler
		h := &captureUDPExportHost{
			onPub: func(fn contract.InboundServiceHandler) {
				handler = fn
			},
		}
		exp := udpforward.NewExport()
		_ = exp.Provision(contract.ProvisionContext{InstanceID: "uexp"}, &udpforward.UDPExportConfig{
			ServiceID:   "udp-race",
			Target:      "127.0.0.1:19999",
			IdleTimeout: schema.Duration(time.Second),
		})
		exp.BindNetworkHost(h)
		if err := exp.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			handler(context.Background(), &noopUDPResetChannel{})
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

type captureUDPExportHost struct {
	contract.NetworkHost
	onPub func(contract.InboundServiceHandler)
}

func (h *captureUDPExportHost) Local() model.PeerIdentity { return model.PeerIdentity{NodeID: "n_exp"} }
func (h *captureUDPExportHost) PublishService(_ model.ServiceDescriptor, _ []contract.ProtocolCodecPlugin, handler contract.InboundServiceHandler) (func(), error) {
	if h.onPub != nil {
		h.onPub(handler)
	}
	return func() {}, nil
}

type noopUDPResetChannel struct{}

func (c *noopUDPResetChannel) ID() model.ChannelID            { return 1 }
func (c *noopUDPResetChannel) Spec() contract.ChannelOpenSpec { return contract.ChannelOpenSpec{} }
func (c *noopUDPResetChannel) Peer() model.PeerIdentity     { return model.PeerIdentity{} }
func (c *noopUDPResetChannel) SendEnvelope(context.Context, contract.Envelope) error {
	return contract.ErrClosed
}
func (c *noopUDPResetChannel) RecvEnvelope(context.Context) (contract.Envelope, error) {
	return contract.Envelope{}, io.EOF
}
func (c *noopUDPResetChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (c *noopUDPResetChannel) Reset(uint32) error { return nil }
func (c *noopUDPResetChannel) Close() error       { return nil }
