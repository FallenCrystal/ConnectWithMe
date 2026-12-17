package tls

import (
	"context"
	"crypto/sha256"
	cryptotls "crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"testing"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

type pipeLink struct {
	meta   *model.LinkMeta
	stream contract.RawStream
}

func (l *pipeLink) Meta() *model.LinkMeta         { return l.meta }
func (l *pipeLink) Stream() contract.RawStream    { return l.stream }
func (l *pipeLink) Packet() contract.FrameCarrier { return nil }
func (l *pipeLink) Close() error                  { return l.stream.Close() }

func TestRegistryAndDirectionConstraint(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("plugin %q not registered", PluginType)
	}
	if spec.LinkKinds != contract.LinkKindStream {
		t.Fatalf("LinkKinds = %v, want LinkKindStream", spec.LinkKinds)
	}
	srvCfg := &Config{Mode: ModeServer, AutoSelfSigned: true}
	inOK, outOK := srvCfg.AllowedDirections()
	if !inOK || outOK {
		t.Fatalf("server AllowedDirections = (%v,%v), want (true,false)", inOK, outOK)
	}
	cliCfg := &Config{Mode: ModeClient, InsecureSkipVerify: true}
	inOK, outOK = cliCfg.AllowedDirections()
	if inOK || !outOK {
		t.Fatalf("client AllowedDirections = (%v,%v), want (false,true)", inOK, outOK)
	}
}

func TestTLS_HandshakePinningAndDirectionEnforcement(t *testing.T) {
	srv := New()
	if err := srv.Provision(contract.ProvisionContext{}, &Config{
		Mode:           ModeServer,
		AutoSelfSigned: true,
	}); err != nil {
		t.Fatalf("server Provision: %v", err)
	}

	// Compute SHA-256 pin of generated server certificate
	certDER := srv.tlsCfg.Certificates[0].Certificate[0]
	sum := sha256.Sum256(certDER)
	pinHex := hex.EncodeToString(sum[:])

	cli := New()
	if err := cli.Provision(contract.ProvisionContext{}, &Config{
		Mode:             ModeClient,
		ServerName:       "localhost",
		PinnedCertSHA256: []string{pinHex},
	}); err != nil {
		t.Fatalf("client Provision: %v", err)
	}

	// Direction enforcement in Decorate
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "tcp"}

	if _, err := srv.Decorate(context.Background(), &pipeLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "test", ep, ep, caps),
		stream: c1,
	}); err == nil {
		t.Fatal("expected server decorator to reject outbound link")
	}
	if _, err := cli.Decorate(context.Background(), &pipeLink{
		meta:   model.NewLinkMeta(model.DirectionInbound, "test", ep, ep, caps),
		stream: c2,
	}); err == nil {
		t.Fatal("expected client decorator to reject inbound link")
	}

	// Valid TLS 1.3 handshake + data exchange over TCP loopback
	lnOK, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lnOK.Close()

	errCh := make(chan error, 2)
	var decIn, decOut contract.RawLink
	go func() {
		conn, err := lnOK.Accept()
		if err != nil {
			errCh <- err
			return
		}
		decIn, err = srv.Decorate(context.Background(), &pipeLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			stream: conn,
		})
		errCh <- err
	}()
	go func() {
		conn, err := net.Dial("tcp", lnOK.Addr().String())
		if err != nil {
			errCh <- err
			return
		}
		decOut, err = cli.Decorate(context.Background(), &pipeLink{
			meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
			stream: conn,
		})
		errCh <- err
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("Decorate failed: %v", err)
		}
	}
	defer decIn.Close()
	defer decOut.Close()

	tlsConn := decOut.Stream().(*cryptotls.Conn)
	if st := tlsConn.ConnectionState(); st.Version != cryptotls.VersionTLS13 {
		t.Fatalf("TLS version = 0x%x, want TLS 1.3 (0x%x)", st.Version, cryptotls.VersionTLS13)
	}

	go func() {
		_, _ = decOut.Stream().Write([]byte("ping-tls13"))
	}()
	buf := make([]byte, 10)
	if _, err := io.ReadFull(decIn.Stream(), buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != "ping-tls13" {
		t.Fatalf("got %q, want ping-tls13", string(buf))
	}

	// Wrong pin must fail
	wrongCli := New()
	if err := wrongCli.Provision(contract.ProvisionContext{}, &Config{
		Mode:             ModeClient,
		ServerName:       "localhost",
		PinnedCertSHA256: []string{"0000000000000000000000000000000000000000000000000000000000000000"},
	}); err != nil {
		t.Fatalf("wrongCli Provision: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = srv.Decorate(context.Background(), &pipeLink{meta: model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps), stream: conn})
	}()
	b2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer b2.Close()
	if _, err := wrongCli.Decorate(context.Background(), &pipeLink{meta: model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps), stream: b2}); err == nil {
		t.Fatal("expected wrong pin to fail TLS handshake")
	}
}
