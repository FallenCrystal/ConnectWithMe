package udpforward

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

type revokingUDPHost struct {
	contract.NetworkHost
	mu        sync.Mutex
	announced map[string]model.EndpointDesc
	revoked   []string
}

func (h *revokingUDPHost) AnnounceLocalEndpoint(name string, ep model.EndpointDesc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.announced == nil {
		h.announced = make(map[string]model.EndpointDesc)
	}
	h.announced[name] = ep
}

func (h *revokingUDPHost) RevokeLocalEndpoint(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.announced, name)
	h.revoked = append(h.revoked, name)
}

func (h *revokingUDPHost) PublishService(_ model.ServiceDescriptor, _ []contract.ProtocolCodecPlugin, _ contract.InboundServiceHandler) (func(), error) {
	return func() {}, nil
}

func TestUDPForward_RevokeLocalEndpointAndLogs(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	host := &revokingUDPHost{}

	imp := NewImport()
	if err := imp.Provision(contract.ProvisionContext{Logger: logger}, &UDPImportConfig{
		ServiceID:      "svc-udp",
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

	exp := NewExport()
	if err := exp.Provision(contract.ProvisionContext{Logger: logger}, &UDPExportConfig{
		ServiceID: "svc-udp-exp",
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
		"udp_import listening",
		"revoked local endpoint",
		"service.udp_import stopped",
		"service.udp_export published service",
		"service.udp_export stopped",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected log substring %q, got:\n%s", want, logs)
		}
	}
}
