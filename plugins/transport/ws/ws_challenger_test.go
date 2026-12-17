package ws_test

import (
	"bytes"
	"context"
	"errors"
	goruntime "runtime"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/plugins/outbound/direct"
	"ConnectWithMe/plugins/transport/ws"
)

// Probe 3B-1: max_message_bytes boundary (== max succeeds vs max + 1 fails).
func TestChallenger_WSMaxMessageBytesBoundary(t *testing.T) {
	const maxMsg = 2048

	srv := ws.New()
	if err := srv.Provision(contract.ProvisionContext{InstanceID: "ws-in"}, &ws.ListenerConfig{
		Listen:          "127.0.0.1:0",
		Path:            "/cwm",
		MaxMessageBytes: maxMsg,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inCh := make(chan contract.RawLink, 4)
	if err := srv.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	dirOB := direct.New()
	_ = dirOB.Provision(contract.ProvisionContext{InstanceID: "direct"}, nil)
	host := &mockHost{outbounds: map[string]contract.OutboundPlugin{"": dirOB, "direct": dirOB}}

	cli := ws.New()
	cli.BindNetworkHost(host)
	conn, _ := cli.Connector(ws.PluginType)

	wsURL := "ws://" + srv.Addr().String() + "/cwm"
	outLink, err := conn.Connect(ctx, "n_srv", &ws.DialSpec{URL: wsURL}, &ws.LocalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer outLink.Close()

	var inLink contract.RawLink
	select {
	case inLink = <-inCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for inbound ws link")
	}
	defer inLink.Close()

	if got := inLink.Packet().MaxFrameBytes(); got != maxMsg {
		t.Fatalf("inbound MaxFrameBytes = %d, want %d", got, maxMsg)
	}

	// 1. Exact boundary == maxMsg (server -> client and client -> server)
	exactOut := model.AcquireBuffer(maxMsg)
	for i := range exactOut.Bytes() {
		exactOut.Bytes()[i] = byte(i)
	}
	expected := append([]byte(nil), exactOut.Bytes()...)
	if err := inLink.Packet().SendFrame(ctx, exactOut); err != nil {
		t.Fatalf("server SendFrame(==max) failed: %v", err)
	}
	got, err := outLink.Packet().RecvFrame(ctx)
	if err != nil {
		t.Fatalf("client RecvFrame(==max) failed: %v", err)
	}
	if !bytes.Equal(got.Bytes(), expected) {
		t.Fatalf("client RecvFrame(==max) payload mismatch")
	}
	got.Release()

	exactIn := model.AcquireBuffer(maxMsg)
	copy(exactIn.Bytes(), expected)
	if err := outLink.Packet().SendFrame(ctx, exactIn); err != nil {
		t.Fatalf("client SendFrame(==max) failed: %v", err)
	}
	gotIn, err := inLink.Packet().RecvFrame(ctx)
	if err != nil {
		t.Fatalf("server RecvFrame(==max) failed: %v", err)
	}
	if !bytes.Equal(gotIn.Bytes(), expected) {
		t.Fatalf("server RecvFrame(==max) payload mismatch")
	}
	gotIn.Release()

	// 2. maxMsg + 1 on server SendFrame -> ErrFrameTooLarge
	tooBigSrv := model.AcquireBuffer(maxMsg + 1)
	if err := inLink.Packet().SendFrame(ctx, tooBigSrv); !errors.Is(err, contract.ErrFrameTooLarge) {
		t.Fatalf("server SendFrame(max+1) = %v, want ErrFrameTooLarge", err)
	}

	// 3. maxMsg + 1 from client -> server RecvFrame must fail (read limit enforced)
	tooBigCli := model.AcquireBuffer(maxMsg + 1)
	if err := outLink.Packet().SendFrame(ctx, tooBigCli); err != nil {
		t.Fatalf("client SendFrame(max+1): %v", err)
	}
	if buf, err := inLink.Packet().RecvFrame(ctx); err == nil {
		buf.Release()
		t.Fatal("server RecvFrame(max+1) unexpectedly succeeded")
	}
}

// Probe 3B-2: Concurrent Close during active traffic under -race & goroutine leak check.
func TestChallenger_WSConcurrentCloseDuringTraffic(t *testing.T) {
	before := goruntime.NumGoroutine()

	srv := ws.New()
	if err := srv.Provision(contract.ProvisionContext{InstanceID: "ws-in"}, &ws.ListenerConfig{
		Listen: "127.0.0.1:0",
		Path:   "/cwm",
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inCh := make(chan contract.RawLink, 4)
	if err := srv.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}

	dirOB := direct.New()
	_ = dirOB.Provision(contract.ProvisionContext{InstanceID: "direct"}, nil)
	host := &mockHost{outbounds: map[string]contract.OutboundPlugin{"": dirOB, "direct": dirOB}}
	cli := ws.New()
	cli.BindNetworkHost(host)
	conn, _ := cli.Connector(ws.PluginType)

	outLink, err := conn.Connect(ctx, "n_srv", &ws.DialSpec{URL: "ws://" + srv.Addr().String() + "/cwm"}, &ws.LocalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inLink := <-inCh

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				b := model.AcquireBuffer(32)
				if err := outLink.Packet().SendFrame(ctx, b); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			b, err := inLink.Packet().RecvFrame(ctx)
			if err != nil {
				return
			}
			b.Release()
		}
	}()
	go func() {
		defer wg.Done()
		for {
			b, err := outLink.Packet().RecvFrame(ctx)
			if err != nil {
				return
			}
			b.Release()
		}
	}()

	time.Sleep(15 * time.Millisecond)
	close(stop)
	_ = outLink.Close()
	_ = inLink.Close()
	_ = srv.Close()
	cancel()
	wg.Wait()

	deadline := time.Now().Add(time.Second)
	for goruntime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := goruntime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutine leak after ws close: before=%d after=%d", before, after)
	}
}
