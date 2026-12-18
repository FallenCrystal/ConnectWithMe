package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/schema"
)

func writeTestPEMPair(t *testing.T, certPath, keyPath, cn string) (pinHex string, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEMBytes, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), string(keyPEMBytes)
}

func runTLSHandshake(t *testing.T, srv, cli *Plugin) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	caps := model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535}
	ep := model.EndpointDesc{Kind: model.EndpointKindIP, Value: ln.Addr().String(), Transport: "tcp"}

	srvErrCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		dec, err := srv.Decorate(context.Background(), &pipeLink{
			meta:   model.NewLinkMeta(model.DirectionInbound, "in", ep, ep, caps),
			stream: c,
		})
		if dec != nil {
			_ = dec.Close()
		} else {
			_ = c.Close()
		}
		srvErrCh <- err
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	decOut, cliErr := cli.Decorate(context.Background(), &pipeLink{
		meta:   model.NewLinkMeta(model.DirectionOutbound, "out", ep, ep, caps),
		stream: conn,
	})
	if decOut != nil {
		_ = decOut.Close()
	} else {
		_ = conn.Close()
	}
	<-srvErrCh
	return cliErr
}

func TestTLS_ReloadCertFilesAndWarnLogs(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "srv.crt")
	keyPath := filepath.Join(dir, "srv.key")

	pin1, keyPEM1 := writeTestPEMPair(t, certPath, keyPath, "cert-v1")

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	srv := New()
	cli := New()
	var _ interface {
		Reload(contract.ProvisionContext, any) error
	} = srv

	pctx := contract.ProvisionContext{Logger: logger}
	srvCfg := &Config{
		Mode:     ModeServer,
		CertFile: schema.FilePath(certPath),
		KeyFile:  schema.FilePath(keyPath),
	}
	if err := srv.Provision(pctx, srvCfg); err != nil {
		t.Fatalf("srv Provision: %v", err)
	}
	if err := cli.Provision(pctx, &Config{
		Mode:             ModeClient,
		ServerName:       "localhost",
		PinnedCertSHA256: []string{pin1},
	}); err != nil {
		t.Fatalf("cli Provision: %v", err)
	}

	if err := runTLSHandshake(t, srv, cli); err != nil {
		t.Fatalf("initial TLS handshake failed: %v", err)
	}

	// Corrupt PEM reload must fail and leave existing valid cert active.
	if err := os.WriteFile(certPath, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.Reload(pctx, srvCfg); err == nil {
		t.Fatal("expected Reload with corrupt PEM to fail")
	}
	if err := runTLSHandshake(t, srv, cli); err != nil {
		t.Fatalf("previous cert should remain intact after failed Reload: %v", err)
	}

	// Rotate PEM files on disk to cert-v2 and reload server.
	pin2, keyPEM2 := writeTestPEMPair(t, certPath, keyPath, "cert-v2")
	if pin1 == pin2 {
		t.Fatal("expected distinct certificate pins after rotation")
	}
	if err := srv.Reload(pctx, srvCfg); err != nil {
		t.Fatalf("srv Reload with rotated cert failed: %v", err)
	}

	// Old client pin must now fail and log Warn.
	if err := runTLSHandshake(t, srv, cli); err == nil {
		t.Fatal("expected handshake with old pin1 to fail after server cert rotation")
	}
	if !strings.Contains(logBuf.String(), `"level":"WARN"`) || !strings.Contains(logBuf.String(), "pin_mismatch") {
		t.Fatalf("expected WARN log for pin_mismatch, got:\n%s", logBuf.String())
	}

	// Reload client with new pin2 -> handshake succeeds again.
	if err := cli.Reload(pctx, &Config{
		Mode:             ModeClient,
		ServerName:       "localhost",
		PinnedCertSHA256: []string{pin2},
	}); err != nil {
		t.Fatalf("cli Reload: %v", err)
	}
	if err := runTLSHandshake(t, srv, cli); err != nil {
		t.Fatalf("handshake after client pin reload failed: %v", err)
	}

	// Assert PEM private key contents NEVER appear in debug logs.
	for _, secret := range []string{keyPEM1, keyPEM2, "BEGIN EC PRIVATE KEY"} {
		if strings.Contains(logBuf.String(), secret) {
			t.Fatalf("TLS private key material leaked into logs!")
		}
	}
}
