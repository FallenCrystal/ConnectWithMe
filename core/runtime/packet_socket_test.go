package runtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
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
)

type mockPacketAddr string

func (a mockPacketAddr) String() string { return string(a) }
func (a mockPacketAddr) Endpoint() model.EndpointDesc {
	return model.EndpointDesc{Kind: model.EndpointKindIP, Value: string(a), Transport: "udp"}
}

type mockRawPacketSocket struct {
	local  model.EndpointDesc
	rxCh   chan mockPkt
	txMu   sync.Mutex
	sent   []mockPkt
	closed atomic.Bool
	once   sync.Once
}

type mockPkt struct {
	data []byte
	addr contract.PacketAddr
}

func newMockRawPacketSocket(local string) *mockRawPacketSocket {
	return &mockRawPacketSocket{
		local: model.EndpointDesc{Kind: model.EndpointKindIP, Value: local, Transport: "udp"},
		rxCh:  make(chan mockPkt, 4096),
	}
}

func (s *mockRawPacketSocket) inject(data []byte, from contract.PacketAddr) {
	cp := make([]byte, len(data))
	copy(cp, data)
	s.rxCh <- mockPkt{data: cp, addr: from}
}

func (s *mockRawPacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	pkt, ok := <-s.rxCh
	if !ok {
		return 0, nil, contract.ErrClosed
	}
	n := copy(p, pkt.data)
	return n, pkt.addr, nil
}

func (s *mockRawPacketSocket) WriteTo(p []byte, to contract.PacketAddr) (int, error) {
	if s.closed.Load() {
		return 0, contract.ErrClosed
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	s.txMu.Lock()
	s.sent = append(s.sent, mockPkt{data: cp, addr: to})
	s.txMu.Unlock()
	return len(p), nil
}

func (s *mockRawPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	if _, err := netip.ParseAddrPort(ep.Value); err != nil {
		return nil, err
	}
	return mockPacketAddr(ep.Value), nil
}

func (s *mockRawPacketSocket) LocalEndpoint() model.EndpointDesc { return s.local }
func (s *mockRawPacketSocket) SetReadDeadline(time.Time) error   { return nil }
func (s *mockRawPacketSocket) Close() error {
	s.once.Do(func() {
		s.closed.Store(true)
		close(s.rxCh)
	})
	return nil
}

func TestSharedPacketSocket_PriorityDispatchAndAttachment(t *testing.T) {
	raw := newMockRawPacketSocket("127.0.0.1:17002")
	sock, err := NewSharedPacketSocket("udp_main", raw)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket: %v", err)
	}
	defer sock.Close()

	// Attachment creates once across concurrent callers
	var createCalls atomic.Int32
	var wg sync.WaitGroup
	results := make([]any, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = sock.Attachment("shared.key", func() any {
				createCalls.Add(1)
				return &struct{ v int }{v: 42}
			})
		}(i)
	}
	wg.Wait()
	if createCalls.Load() != 1 {
		t.Fatalf("Attachment created %d times, want 1", createCalls.Load())
	}
	for i := 1; i < len(results); i++ {
		if results[i] != results[0] {
			t.Fatalf("Attachment returned distinct pointers")
		}
	}

	// Low-priority broad classifier vs high-priority STUN-like classifier (magic 0x2112A442 at bytes 4..7)
	lowSub, err := sock.Subscribe("udp", 0, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 5 && pkt[4] >= 0x01 && pkt[4] <= 0x25
	})
	if err != nil {
		t.Fatalf("Subscribe low: %v", err)
	}
	defer lowSub.Close()

	highSub, err := sock.Subscribe("stun", 100, func(pkt []byte, _ contract.PacketAddr) bool {
		return len(pkt) >= 8 && binary.BigEndian.Uint32(pkt[4:8]) == 0x2112A442
	})
	if err != nil {
		t.Fatalf("Subscribe high: %v", err)
	}
	defer highSub.Close()

	stunPkt := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0x99}
	udpPkt := []byte{0x11, 0x22, 0x33, 0x44, 0x01, 0xAA, 0xBB}
	junkPkt := []byte{0xFF}

	raw.inject(stunPkt, mockPacketAddr("198.51.100.1:3478"))
	raw.inject(udpPkt, mockPacketAddr("198.51.100.2:17002"))
	raw.inject(junkPkt, mockPacketAddr("198.51.100.3:9999"))

	buf := make([]byte, 64)
	n, from, err := highSub.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], stunPkt) || from.String() != "198.51.100.1:3478" {
		t.Fatalf("highSub got (%x, %v, %v), want stunPkt", buf[:n], from, err)
	}
	n, from, err = lowSub.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], udpPkt) || from.String() != "198.51.100.2:17002" {
		t.Fatalf("lowSub got (%x, %v, %v), want udpPkt", buf[:n], from, err)
	}

	// Wait briefly for junk packet to be processed
	deadline := time.Now().Add(time.Second)
	for sock.DroppedUnmatched() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if sock.DroppedUnmatched() != 1 {
		t.Fatalf("DroppedUnmatched = %d, want 1", sock.DroppedUnmatched())
	}

	// WriteTo goes straight to underlying socket
	if _, err := highSub.WriteTo([]byte("out"), mockPacketAddr("198.51.100.1:3478")); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	raw.txMu.Lock()
	sentCount := len(raw.sent)
	raw.txMu.Unlock()
	if sentCount != 1 {
		t.Fatalf("sentCount = %d, want 1", sentCount)
	}
}

func TestSharedPacketSocket_OverflowDropsOldest(t *testing.T) {
	raw := newMockRawPacketSocket("127.0.0.1:17003")
	sock, err := NewSharedPacketSocket("udp_ovf", raw)
	if err != nil {
		t.Fatalf("NewSharedPacketSocket: %v", err)
	}
	defer sock.Close()

	sub, err := sock.Subscribe("all", 10, func(_ []byte, _ contract.PacketAddr) bool { return true })
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	const total = DefaultSubscriptionQueueDepth + 10
	for i := 0; i < total; i++ {
		var pkt [4]byte
		binary.BigEndian.PutUint32(pkt[:], uint32(i))
		raw.inject(pkt[:], mockPacketAddr("10.0.0.1:1000"))
	}

	// Wait until readLoop finishes draining raw.rxCh
	deadline := time.Now().Add(2 * time.Second)
	for sock.DroppedOverflow() < 10 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sock.DroppedOverflow() != 10 {
		t.Fatalf("DroppedOverflow = %d, want 10", sock.DroppedOverflow())
	}

	// Oldest 10 (0..9) should have been dropped; first read must be 10.
	var buf [4]byte
	n, _, err := sub.ReadFrom(buf[:])
	if err != nil || n != 4 {
		t.Fatalf("ReadFrom: (%d, %v)", n, err)
	}
	if got := binary.BigEndian.Uint32(buf[:]); got != 10 {
		t.Fatalf("first surviving packet = %d, want 10 (oldest 0..9 dropped)", got)
	}

	if err := sock.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, err := sub.ReadFrom(buf[:]); !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("expected ErrClosed after socket Close, got %v", err)
	}
}

type mockReadStep struct {
	data []byte
	from contract.PacketAddr
	err  error
}

type scriptedPacketSocket struct {
	local      model.EndpointDesc
	steps      chan mockReadStep
	readCalls  atomic.Int32
	closed     atomic.Bool
	closeOnce  sync.Once
	closedCh   chan struct{}
	repeatLast bool
	lastErr    error
}

func newScriptedPacketSocket(local string) *scriptedPacketSocket {
	return &scriptedPacketSocket{
		local:    model.EndpointDesc{Kind: model.EndpointKindIP, Value: local, Transport: "udp"},
		steps:    make(chan mockReadStep, 128),
		closedCh: make(chan struct{}),
	}
}

func (s *scriptedPacketSocket) ReadFrom(p []byte) (int, contract.PacketAddr, error) {
	s.readCalls.Add(1)
	select {
	case <-s.closedCh:
		return 0, nil, net.ErrClosed
	case st, ok := <-s.steps:
		if !ok {
			if s.repeatLast && s.lastErr != nil {
				return 0, nil, s.lastErr
			}
			return 0, nil, contract.ErrClosed
		}
		if st.err != nil {
			return 0, nil, st.err
		}
		n := copy(p, st.data)
		return n, st.from, nil
	}
}

func (s *scriptedPacketSocket) WriteTo(p []byte, _ contract.PacketAddr) (int, error) {
	if s.closed.Load() {
		return 0, contract.ErrClosed
	}
	return len(p), nil
}

func (s *scriptedPacketSocket) ResolveAddr(ep model.EndpointDesc) (contract.PacketAddr, error) {
	return mockPacketAddr(ep.Value), nil
}

func (s *scriptedPacketSocket) LocalEndpoint() model.EndpointDesc { return s.local }
func (s *scriptedPacketSocket) SetReadDeadline(time.Time) error   { return nil }
func (s *scriptedPacketSocket) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.closedCh)
	})
	return nil
}

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

type temporaryErr struct{}

func (temporaryErr) Error() string   { return "temporary udp glitch" }
func (temporaryErr) Temporary() bool { return true }

func TestSharedPacketSocket_SurvivesTransientReadErrors(t *testing.T) {
	var logMu sync.Mutex
	var logBuf bytes.Buffer
	syncWriter := &lockedBufferWriter{mu: &logMu, buf: &logBuf}
	logger := slog.New(slog.NewJSONHandler(syncWriter, &slog.HandlerOptions{Level: slog.LevelDebug}))

	raw := newScriptedPacketSocket("127.0.0.1:17004")
	sock, err := newSharedPacketSocketWithLogger("udp_hardened", raw, logger)
	if err != nil {
		t.Fatalf("newSharedPacketSocketWithLogger: %v", err)
	}
	defer sock.Close()

	sub, err := sock.Subscribe("all", 10, func(_ []byte, _ contract.PacketAddr) bool { return true })
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	wsaConnReset := &net.OpError{
		Op:  "read",
		Net: "udp",
		Err: &os.SyscallError{Syscall: "wsarecvfrom", Err: syscall.Errno(10054)},
	}
	raw.steps <- mockReadStep{err: wsaConnReset}
	raw.steps <- mockReadStep{err: &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}}
	raw.steps <- mockReadStep{err: &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNRESET}}
	raw.steps <- mockReadStep{err: timeoutNetErr{}}
	raw.steps <- mockReadStep{err: temporaryErr{}}
	raw.steps <- mockReadStep{data: []byte("pkt-after-transient-1"), from: mockPacketAddr("198.51.100.1:1111")}
	for i := 0; i < maxImmediateTransientReadErrors+4; i++ {
		raw.steps <- mockReadStep{err: wsaConnReset}
	}
	raw.steps <- mockReadStep{data: []byte("pkt-after-burst-2"), from: mockPacketAddr("198.51.100.2:2222")}

	buf := make([]byte, 64)
	n, from, err := sub.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pkt-after-transient-1" || from.String() != "198.51.100.1:1111" {
		t.Fatalf("first surviving packet = (%q, %v, %v), want pkt-after-transient-1", buf[:n], from, err)
	}
	n, from, err = sub.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pkt-after-burst-2" || from.String() != "198.51.100.2:2222" {
		t.Fatalf("second surviving packet = (%q, %v, %v), want pkt-after-burst-2", buf[:n], from, err)
	}

	if err := sock.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if strings.Contains(logs, "terminated unexpectedly") {
		t.Fatalf("unexpected fatal termination log on transient errors:\n%s", logs)
	}
	warnCount := strings.Count(logs, "transient read error on shared packet socket")
	if warnCount == 0 || warnCount > 2 {
		t.Fatalf("expected rate-limited transient warn log (1..2 entries), got %d:\n%s", warnCount, logs)
	}
}

func TestSharedPacketSocket_ConsecutiveFatalErrorsTerminateSafely(t *testing.T) {
	var logMu sync.Mutex
	var logBuf bytes.Buffer
	syncWriter := &lockedBufferWriter{mu: &logMu, buf: &logBuf}
	logger := slog.New(slog.NewJSONHandler(syncWriter, &slog.HandlerOptions{Level: slog.LevelDebug}))

	raw := newScriptedPacketSocket("127.0.0.1:17005")
	raw.repeatLast = true
	raw.lastErr = errors.New("synthetic dead fd")

	sock, err := newSharedPacketSocketWithLogger("udp_fatal", raw, logger)
	if err != nil {
		t.Fatalf("newSharedPacketSocketWithLogger: %v", err)
	}
	defer sock.Close()

	sub, err := sock.Subscribe("all", 10, func(_ []byte, _ contract.PacketAddr) bool { return true })
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	// Single unknown error followed by a good packet must NOT kill the readLoop.
	raw.steps <- mockReadStep{err: errors.New("one-off non-transient glitch")}
	raw.steps <- mockReadStep{data: []byte("still-alive"), from: mockPacketAddr("198.51.100.9:9999")}
	close(raw.steps) // Thereafter returns raw.lastErr repeatedly.

	buf := make([]byte, 64)
	n, _, err := sub.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "still-alive" {
		t.Fatalf("expected packet after one-off error, got (%q, %v)", buf[:n], err)
	}

	// Wait for readLoop to terminate after maxConsecutiveFatalReadErrors without busy-spinning.
	done := make(chan struct{})
	go func() {
		sock.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("readLoop did not terminate on consecutive fatal errors")
	}

	// 1 one-off err + 1 good pkt + maxConsecutiveFatalReadErrors fatal calls.
	wantCalls := int32(2 + maxConsecutiveFatalReadErrors)
	if got := raw.readCalls.Load(); got != wantCalls {
		t.Fatalf("ReadFrom call count = %d, want %d", got, wantCalls)
	}

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logs, "shared packet socket read loop terminated unexpectedly") {
		t.Fatalf("expected Error log after consecutive fatal read errors, got:\n%s", logs)
	}
}

func TestSharedPacketSocket_ExitsCleanlyOnEOF(t *testing.T) {
	var logMu sync.Mutex
	var logBuf bytes.Buffer
	syncWriter := &lockedBufferWriter{mu: &logMu, buf: &logBuf}
	logger := slog.New(slog.NewJSONHandler(syncWriter, &slog.HandlerOptions{Level: slog.LevelDebug}))

	raw := newScriptedPacketSocket("127.0.0.1:17006")
	raw.steps <- mockReadStep{err: io.EOF}

	sock, err := newSharedPacketSocketWithLogger("udp_eof", raw, logger)
	if err != nil {
		t.Fatalf("newSharedPacketSocketWithLogger: %v", err)
	}

	done := make(chan struct{})
	go func() {
		sock.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("readLoop did not exit on io.EOF")
	}
	_ = sock.Close()

	logMu.Lock()
	logs := logBuf.String()
	logMu.Unlock()
	if strings.Contains(logs, "terminated unexpectedly") {
		t.Fatalf("expected clean exit on io.EOF without error log, got:\n%s", logs)
	}
}

type lockedBufferWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedBufferWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
