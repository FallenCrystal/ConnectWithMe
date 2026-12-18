package udpforward

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type scriptedReadEvent struct {
	data []byte
	from netip.AddrPort
	err  error
}

type scriptedUDPConn struct {
	localAddr  net.Addr
	events     chan scriptedReadEvent
	readCalls  atomic.Int32
	repeatLast bool
	lastErr    error

	writeMu sync.Mutex
	writes  []struct {
		data []byte
		addr netip.AddrPort
	}
	writeNotify chan struct{}

	closed    atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
}

func newScriptedUDPConn(local string) *scriptedUDPConn {
	ua, _ := net.ResolveUDPAddr("udp", local)
	return &scriptedUDPConn{
		localAddr:   ua,
		events:      make(chan scriptedReadEvent, 128),
		writeNotify: make(chan struct{}, 16),
		closedCh:    make(chan struct{}),
	}
}

func (c *scriptedUDPConn) LocalAddr() net.Addr { return c.localAddr }

func (c *scriptedUDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	c.readCalls.Add(1)
	select {
	case <-c.closedCh:
		return 0, netip.AddrPort{}, net.ErrClosed
	case ev, ok := <-c.events:
		if !ok {
			if c.repeatLast && c.lastErr != nil {
				return 0, netip.AddrPort{}, c.lastErr
			}
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		if ev.err != nil {
			return 0, netip.AddrPort{}, ev.err
		}
		n := copy(b, ev.data)
		return n, ev.from, nil
	}
}

func (c *scriptedUDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), b...)
	c.writeMu.Lock()
	c.writes = append(c.writes, struct {
		data []byte
		addr netip.AddrPort
	}{data: cp, addr: addr})
	c.writeMu.Unlock()
	select {
	case c.writeNotify <- struct{}{}:
	default:
	}
	return len(b), nil
}

func (c *scriptedUDPConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
	})
	return nil
}

type fakeImportChannel struct {
	id        model.ChannelID
	inCh      chan contract.Envelope
	outCh     chan contract.Envelope
	closed    chan struct{}
	closeOnce sync.Once
}

func newFakeImportChannel() *fakeImportChannel {
	return &fakeImportChannel{
		id:     1,
		inCh:   make(chan contract.Envelope, 16),
		outCh:  make(chan contract.Envelope, 16),
		closed: make(chan struct{}),
	}
}

func (c *fakeImportChannel) ID() model.ChannelID { return c.id }
func (c *fakeImportChannel) Spec() contract.ChannelOpenSpec {
	return contract.ChannelOpenSpec{Delivery: model.DeliveryUnreliableMessage, PayloadProto: model.ProtoRawDatagram}
}
func (c *fakeImportChannel) Peer() model.PeerIdentity { return model.PeerIdentity{NodeID: "n_peer"} }
func (c *fakeImportChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (c *fakeImportChannel) Reset(uint32) error { return c.Close() }
func (c *fakeImportChannel) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *fakeImportChannel) SendEnvelope(ctx context.Context, env contract.Envelope) error {
	select {
	case <-c.closed:
		if env.Payload != nil {
			env.Payload.Release()
		}
		return contract.ErrClosed
	case <-ctx.Done():
		if env.Payload != nil {
			env.Payload.Release()
		}
		return ctx.Err()
	case c.outCh <- env:
		return nil
	}
}
func (c *fakeImportChannel) RecvEnvelope(ctx context.Context) (contract.Envelope, error) {
	select {
	case <-c.closed:
		return contract.Envelope{}, contract.ErrClosed
	case <-ctx.Done():
		return contract.Envelope{}, ctx.Err()
	case env, ok := <-c.inCh:
		if !ok {
			return contract.Envelope{}, contract.ErrClosed
		}
		return env, nil
	}
}

type fakeImportHost struct {
	contract.NetworkHost
	ch *fakeImportChannel
}

func (h *fakeImportHost) AnnounceLocalEndpoint(string, model.EndpointDesc) {}
func (h *fakeImportHost) RevokeLocalEndpoint(string)                       {}
func (h *fakeImportHost) OpenServiceChannel(_ context.Context, _ contract.OpenServiceRequest) (contract.Channel, error) {
	return h.ch, nil
}

type udpTimeoutErr struct{}

func (udpTimeoutErr) Error() string   { return "i/o timeout" }
func (udpTimeoutErr) Timeout() bool   { return true }
func (udpTimeoutErr) Temporary() bool { return true }

type udpTemporaryErr struct{}

func (udpTemporaryErr) Error() string   { return "temporary udp error" }
func (udpTemporaryErr) Temporary() bool { return true }

func TestUDPImport_SurvivesTransientReadErrors(t *testing.T) {
	var logs lockedBuf
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ch := newFakeImportChannel()
	host := &fakeImportHost{ch: ch}
	conn := newScriptedUDPConn("127.0.0.1:19132")

	imp := NewImport()
	imp.listenUDP = func(string) (udpPacketConn, error) { return conn, nil }
	if err := imp.Provision(contract.ProvisionContext{Logger: logger}, &UDPImportConfig{
		ServiceID:      "udp-resilient",
		Listen:         "127.0.0.1:19132",
		IdleTimeout:    schema.Duration(5 * time.Second),
		WaitForCatalog: false,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	imp.BindNetworkHost(host)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := imp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer stopCancel()
		if err := imp.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	clientAP := netip.MustParseAddrPort("127.0.0.1:45678")
	wsaConnReset := &net.OpError{
		Op:  "read",
		Net: "udp",
		Err: &os.SyscallError{Syscall: "wsarecvfrom", Err: syscall.Errno(10054)},
	}

	conn.events <- scriptedReadEvent{err: wsaConnReset}
	conn.events <- scriptedReadEvent{err: &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}}
	conn.events <- scriptedReadEvent{err: udpTimeoutErr{}}
	conn.events <- scriptedReadEvent{err: udpTemporaryErr{}}
	conn.events <- scriptedReadEvent{data: []byte("dgram-1"), from: clientAP}
	for i := 0; i < maxImmediateTransientReadErrors+4; i++ {
		conn.events <- scriptedReadEvent{err: wsaConnReset}
	}
	conn.events <- scriptedReadEvent{data: []byte("dgram-2"), from: clientAP}

	for _, want := range []string{"dgram-1", "dgram-2"} {
		select {
		case env := <-ch.outCh:
			got := string(env.Payload.Bytes())
			env.Payload.Release()
			if got != want {
				t.Fatalf("forwarded datagram = %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for forwarded datagram %q after transient errors", want)
		}
	}

	// Verify reverse path still writes back to client.
	reply := model.AcquireBuffer(4)
	copy(reply.Bytes(), "pong")
	ch.inCh <- contract.Envelope{Proto: model.ProtoRawDatagram, Payload: reply}
	select {
	case <-conn.writeNotify:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reverse WriteToUDPAddrPort")
	}
	conn.writeMu.Lock()
	if len(conn.writes) != 1 || string(conn.writes[0].data) != "pong" || conn.writes[0].addr != clientAP {
		conn.writeMu.Unlock()
		t.Fatalf("unexpected reverse writes: %+v", conn.writes)
	}
	conn.writeMu.Unlock()

	logText := logs.String()
	if strings.Contains(logText, "terminated after consecutive fatal errors") {
		t.Fatalf("unexpected fatal termination log:\n%s", logText)
	}
	warnCount := strings.Count(logText, "service.udp_import transient read error; continuing")
	if warnCount == 0 || warnCount > 2 {
		t.Fatalf("expected rate-limited transient warn log (1..2 entries), got %d:\n%s", warnCount, logText)
	}
}

func TestUDPImport_ConsecutiveFatalReadErrorsTerminateWithoutBusySpin(t *testing.T) {
	var logs lockedBuf
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ch := newFakeImportChannel()
	host := &fakeImportHost{ch: ch}
	conn := newScriptedUDPConn("127.0.0.1:19133")
	conn.repeatLast = true
	conn.lastErr = errors.New("synthetic dead udp listener fd")
	close(conn.events)

	imp := NewImport()
	imp.listenUDP = func(string) (udpPacketConn, error) { return conn, nil }
	if err := imp.Provision(contract.ProvisionContext{Logger: logger}, &UDPImportConfig{
		ServiceID:      "udp-fatal",
		Listen:         "127.0.0.1:19133",
		IdleTimeout:    schema.Duration(5 * time.Second),
		WaitForCatalog: false,
	}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	imp.BindNetworkHost(host)

	if err := imp.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	done := make(chan struct{})
	go func() {
		imp.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("udp_import readLoop did not terminate on consecutive fatal errors")
	}

	if got := conn.readCalls.Load(); got != maxConsecutiveFatalReadErrors {
		t.Fatalf("ReadFromUDPAddrPort calls = %d, want %d", got, maxConsecutiveFatalReadErrors)
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := imp.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	if !strings.Contains(logs.String(), "service.udp_import read loop terminated after consecutive fatal errors") {
		t.Fatalf("expected fatal termination Error log, got:\n%s", logs.String())
	}
}
