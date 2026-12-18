package tcpforward

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
)

type revokingTCPHost struct {
	contract.NetworkHost
	mu        sync.Mutex
	announced map[string]model.EndpointDesc
	revoked   []string
	published bool
}

func (h *revokingTCPHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.announced == nil {
		h.announced = make(map[string]model.EndpointDesc)
	}
	h.announced[name] = ep
}

func (h *revokingTCPHost) RevokeLocalEndpoint(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.announced, name)
	h.revoked = append(h.revoked, name)
}

func (h *revokingTCPHost) PublishService(_ model.ServiceDescriptor, _ []contract.ProtocolCodecPlugin, _ contract.InboundServiceHandler) (func(), error) {
	h.mu.Lock()
	h.published = true
	h.mu.Unlock()
	return func() {}, nil
}

func TestTCPForward_RevokeLocalEndpointAndLogs(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	host := &revokingTCPHost{}

	imp := NewImport()
	if err := imp.Provision(contract.ProvisionContext{Logger: logger}, &ImportConfig{
		ServiceID:      "svc-tcp",
		Listen:         "127.0.0.1:0",
		WaitForCatalog: false,
	}); err != nil {
		t.Fatalf("Import Provision: %v", err)
	}
	imp.BindNetworkHost(host)

	if err := imp.Start(context.Background()); err != nil {
		t.Fatalf("Import Start: %v", err)
	}

	host.mu.Lock()
	if _, ok := host.announced["listen"]; !ok {
		host.mu.Unlock()
		t.Fatal("expected AnnounceLocalEndpoint(\"listen\") on Start")
	}
	host.mu.Unlock()

	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := imp.Stop(stopCtx); err != nil {
		t.Fatalf("Import Stop: %v", err)
	}

	host.mu.Lock()
	revoked := append([]string(nil), host.revoked...)
	_, stillPresent := host.announced["listen"]
	host.mu.Unlock()

	if len(revoked) != 1 || revoked[0] != "listen" || stillPresent {
		t.Fatalf("expected RevokeLocalEndpoint(\"listen\") on Stop, revoked=%v stillPresent=%v", revoked, stillPresent)
	}

	// Verify ExportPlugin publish and stop logs.
	exp := NewExport()
	if err := exp.Provision(contract.ProvisionContext{Logger: logger}, &ExportConfig{
		ServiceID: "svc-tcp-exp",
		Target:    "127.0.0.1:9999",
	}); err != nil {
		t.Fatalf("Export Provision: %v", err)
	}
	exp.BindNetworkHost(host)
	if err := exp.Start(context.Background()); err != nil {
		t.Fatalf("Export Start: %v", err)
	}
	if err := exp.Stop(stopCtx); err != nil {
		t.Fatalf("Export Stop: %v", err)
	}

	logs := logBuf.String()
	for _, want := range []string{
		"tcp_import listening",
		"revoked local endpoint",
		"service.tcp_import stopped",
		"service.tcp_export published service",
		"service.tcp_export stopped",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log substring %q, got:\n%s", want, logs)
		}
	}
}
