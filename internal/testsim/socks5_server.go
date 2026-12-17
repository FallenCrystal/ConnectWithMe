package testsim

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
)

// SOCKS5Config configures an in-process SOCKS5 test server.
type SOCKS5Config struct {
	ListenAddr  string // Defaults to "127.0.0.1:0"
	Username    string
	Password    string
	DisableUDP  bool
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SOCKS5Stats tracks operations handled by the SOCKS5 test server.
type SOCKS5Stats struct {
	ConnectCount          atomic.Int64
	UDPAssociateCount     atomic.Int64
	ActiveUDPAssociations atomic.Int64
	DroppedFrags          atomic.Int64
	UDPRelayedPackets     atomic.Int64
	UDPRelayedBytes       atomic.Int64
}

// SOCKS5Server is an in-process RFC 1928 / RFC 1929 SOCKS5 test server supporting
// CONNECT and UDP ASSOCIATE.
type SOCKS5Server struct {
	cfg       SOCKS5Config
	ln        net.Listener
	stats     SOCKS5Stats
	closeOnce sync.Once
	closedCh  chan struct{}
	wg        sync.WaitGroup
}

// StartSOCKS5Server starts an in-process SOCKS5 test server.
func StartSOCKS5Server(cfg SOCKS5Config) (*SOCKS5Server, error) {
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if cfg.DialContext == nil {
		var d net.Dialer
		cfg.DialContext = d.DialContext
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &SOCKS5Server{
		cfg:      cfg,
		ln:       ln,
		closedCh: make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the listening host:port of the SOCKS5 server.
func (s *SOCKS5Server) Addr() string {
	return s.ln.Addr().String()
}

// Stats returns the server's atomic counters.
func (s *SOCKS5Server) Stats() *SOCKS5Stats {
	return &s.stats
}

// Close shuts down the SOCKS5 server and waits for active handlers to finish.
func (s *SOCKS5Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closedCh)
		err = s.ln.Close()
	})
	s.wg.Wait()
	return err
}

func (s *SOCKS5Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *SOCKS5Server) handleConn(c net.Conn) {
	defer c.Close()

	// Ensure server Close terminates active client connections.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-s.closedCh:
			_ = c.Close()
		case <-done:
		}
	}()

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	requireAuth := s.cfg.Username != "" || s.cfg.Password != ""
	var chosen byte = 0xFF
	for _, m := range methods {
		if requireAuth && m == 0x02 {
			chosen = 0x02
			break
		}
		if !requireAuth && m == 0x00 {
			chosen = 0x00
			break
		}
	}
	if _, err := c.Write([]byte{0x05, chosen}); err != nil || chosen == 0xFF {
		return
	}

	if chosen == 0x02 {
		if !s.authenticateUserPass(c) {
			return
		}
	}

	// Read request: VER CMD RSV ATYP
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]
	host, port, err := readSOCKSAddr(c, atyp)
	if err != nil {
		_ = writeSOCKSReply(c, 0x08, netip.AddrPort{})
		return
	}
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	switch cmd {
	case 0x01: // CONNECT
		s.handleConnect(c, targetAddr)
	case 0x03: // UDP ASSOCIATE
		s.handleUDPAssociate(c, targetAddr)
	default:
		_ = writeSOCKSReply(c, 0x07, netip.AddrPort{})
	}
}

func (s *SOCKS5Server) authenticateUserPass(c net.Conn) bool {
	var uhdr [2]byte
	if _, err := io.ReadFull(c, uhdr[:]); err != nil || uhdr[0] != 0x01 {
		return false
	}
	ubuf := make([]byte, uhdr[1])
	if _, err := io.ReadFull(c, ubuf); err != nil {
		return false
	}
	var plen [1]byte
	if _, err := io.ReadFull(c, plen[:]); err != nil {
		return false
	}
	pbuf := make([]byte, plen[0])
	if _, err := io.ReadFull(c, pbuf); err != nil {
		return false
	}
	if string(ubuf) != s.cfg.Username || string(pbuf) != s.cfg.Password {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err == nil
}

func (s *SOCKS5Server) handleConnect(c net.Conn, targetAddr string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.closedCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	up, err := s.cfg.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		_ = writeSOCKSReply(c, 0x05, netip.AddrPort{})
		return
	}
	defer up.Close()

	var bnd netip.AddrPort
	if ta, ok := up.LocalAddr().(*net.TCPAddr); ok {
		if ip, ok2 := netip.AddrFromSlice(ta.IP); ok2 {
			bnd = netip.AddrPortFrom(ip.Unmap(), uint16(ta.Port))
		}
	}
	if err := writeSOCKSReply(c, 0x00, bnd); err != nil {
		return
	}
	s.stats.ConnectCount.Add(1)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, c)
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, up)
		if tc, ok := c.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *SOCKS5Server) handleUDPAssociate(c net.Conn, _ string) {
	if s.cfg.DisableUDP {
		_ = writeSOCKSReply(c, 0x07, netip.AddrPort{})
		return
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = writeSOCKSReply(c, 0x01, netip.AddrPort{})
		return
	}
	defer pc.Close()

	ua := pc.LocalAddr().(*net.UDPAddr)
	ip, _ := netip.AddrFromSlice(ua.IP)
	bnd := netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
	if err := writeSOCKSReply(c, 0x00, bnd); err != nil {
		return
	}

	s.stats.UDPAssociateCount.Add(1)
	s.stats.ActiveUDPAssociations.Add(1)
	defer s.stats.ActiveUDPAssociations.Add(-1)

	var clientUDPAddrMu sync.Mutex
	var clientUDPAddr *net.UDPAddr

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			udpFrom, ok := from.(*net.UDPAddr)
			if !ok {
				continue
			}

			clientUDPAddrMu.Lock()
			curClient := clientUDPAddr
			// If we don't know client's UDP addr yet, or packet arrives from client's UDP addr,
			// treat it as outbound SOCKS5 UDP datagram from client -> target.
			isFromClient := false
			if curClient == nil {
				// First packet on this association establishes client's UDP address
				// if it starts with valid SOCKS5 UDP RSV=0x0000.
				if n >= 4 && buf[0] == 0x00 && buf[1] == 0x00 {
					cp := *udpFrom
					clientUDPAddr = &cp
					isFromClient = true
				}
			} else if curClient.IP.Equal(udpFrom.IP) && curClient.Port == udpFrom.Port {
				isFromClient = true
			}
			clientUDPAddrMu.Unlock()

			if isFromClient {
				if n < 4 || buf[0] != 0x00 || buf[1] != 0x00 {
					continue
				}
				if buf[2] != 0x00 {
					// FRAG != 0 must be dropped per 05 §1.2.
					s.stats.DroppedFrags.Add(1)
					continue
				}
				host, port, off, err := parseSOCKSAddrSlice(buf[3:n])
				if err != nil {
					continue
				}
				payload := buf[3+off : n]
				dst, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
				if err != nil {
					continue
				}
				if _, err := pc.WriteTo(payload, dst); err == nil {
					s.stats.UDPRelayedPackets.Add(1)
					s.stats.UDPRelayedBytes.Add(int64(len(payload)))
				}
				continue
			}

			// Otherwise, packet arrived from target -> wrap with SOCKS5 UDP header and send to client.
			if curClient == nil {
				continue
			}
			fromIP, ok := netip.AddrFromSlice(udpFrom.IP)
			if !ok {
				continue
			}
			ap := netip.AddrPortFrom(fromIP.Unmap(), uint16(udpFrom.Port))
			wrapped := encodeSOCKSUDPPacket(ap, buf[:n])
			if _, err := pc.WriteTo(wrapped, curClient); err == nil {
				s.stats.UDPRelayedPackets.Add(1)
				s.stats.UDPRelayedBytes.Add(int64(n))
			}
		}
	}()

	// Keep TCP control connection open until closed by client or server.
	var drain [64]byte
	for {
		if _, err := c.Read(drain[:]); err != nil {
			break
		}
	}
	_ = pc.Close()
	<-relayDone
}

func readSOCKSAddr(r io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		ip := netip.AddrFrom4([4]byte(b[:4]))
		port := binary.BigEndian.Uint16(b[4:6])
		return ip.String(), port, nil
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		host := string(buf[:l[0]])
		port := binary.BigEndian.Uint16(buf[l[0]:])
		return host, port, nil
	case 0x04:
		var b [18]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		ip := netip.AddrFrom16([16]byte(b[:16]))
		port := binary.BigEndian.Uint16(b[16:18])
		return ip.String(), port, nil
	default:
		return "", 0, fmt.Errorf("unsupported atyp 0x%02x", atyp)
	}
}

func parseSOCKSAddrSlice(b []byte) (string, uint16, int, error) {
	if len(b) < 1 {
		return "", 0, 0, errors.New("short socks addr")
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return "", 0, 0, errors.New("short ipv4 socks addr")
		}
		ip := netip.AddrFrom4([4]byte(b[1:5]))
		port := binary.BigEndian.Uint16(b[5:7])
		return ip.String(), port, 7, nil
	case 0x03:
		if len(b) < 2 {
			return "", 0, 0, errors.New("short domain socks addr")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", 0, 0, errors.New("short domain payload")
		}
		host := string(b[2 : 2+l])
		port := binary.BigEndian.Uint16(b[2+l : 4+l])
		return host, port, 4 + l, nil
	case 0x04:
		if len(b) < 19 {
			return "", 0, 0, errors.New("short ipv6 socks addr")
		}
		ip := netip.AddrFrom16([16]byte(b[1:17]))
		port := binary.BigEndian.Uint16(b[17:19])
		return ip.String(), port, 19, nil
	default:
		return "", 0, 0, fmt.Errorf("unsupported atyp 0x%02x", b[0])
	}
}

func writeSOCKSReply(w io.Writer, rep byte, bnd netip.AddrPort) error {
	addr := bnd.Addr().Unmap()
	if !addr.IsValid() {
		addr = netip.IPv4Unspecified()
	}
	if addr.Is4() {
		a4 := addr.As4()
		var buf [10]byte
		buf[0] = 0x05
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = 0x01
		copy(buf[4:8], a4[:])
		binary.BigEndian.PutUint16(buf[8:10], bnd.Port())
		_, err := w.Write(buf[:])
		return err
	}
	a16 := addr.As16()
	var buf [22]byte
	buf[0] = 0x05
	buf[1] = rep
	buf[2] = 0x00
	buf[3] = 0x04
	copy(buf[4:20], a16[:])
	binary.BigEndian.PutUint16(buf[20:22], bnd.Port())
	_, err := w.Write(buf[:])
	return err
}

func encodeSOCKSUDPPacket(src netip.AddrPort, payload []byte) []byte {
	addr := src.Addr().Unmap()
	if addr.Is4() {
		out := make([]byte, 10+len(payload))
		out[3] = 0x01
		a4 := addr.As4()
		copy(out[4:8], a4[:])
		binary.BigEndian.PutUint16(out[8:10], src.Port())
		copy(out[10:], payload)
		return out
	}
	out := make([]byte, 22+len(payload))
	out[3] = 0x04
	a16 := addr.As16()
	copy(out[4:20], a16[:])
	binary.BigEndian.PutUint16(out[20:22], src.Port())
	copy(out[22:], payload)
	return out
}
