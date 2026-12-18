package model_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/model"
)

func TestLinkMeta_ImmutabilityAndEffectiveRemote(t *testing.T) {
	localAttrs := map[string]string{"iface": "eth0"}
	remoteAttrs := map[string]string{"hop": "direct"}
	localEP := model.EndpointDesc{
		Kind:       model.EndpointKindIP,
		Value:      "10.0.0.1:17000",
		Transport:  "tcp",
		Attributes: localAttrs,
	}
	immediateEP := model.EndpointDesc{
		Kind:       model.EndpointKindIP,
		Value:      "192.0.2.10:5000",
		Transport:  "tcp",
		Attributes: remoteAttrs,
	}
	caps := model.LinkCapabilities{
		NativeReliability: model.ReliabilityOrderedStream,
		MaxFrameBytes:     65535,
		SupportsRoaming:   false,
		IsRelay:           false,
		CostWeight:        100,
	}

	meta := model.NewLinkMeta(model.DirectionInbound, "in-tcp", localEP, immediateEP, caps)

	// Mutating caller-held EndpointDesc maps after NewLinkMeta must not affect LinkMeta.
	localAttrs["iface"] = "mutated"
	remoteAttrs["hop"] = "mutated"

	if meta.Direction() != model.DirectionInbound {
		t.Fatalf("Direction() = %v, want DirectionInbound", meta.Direction())
	}
	if meta.SourceID() != "in-tcp" {
		t.Fatalf("SourceID() = %q, want in-tcp", meta.SourceID())
	}
	if meta.LinkID() != 0 || meta.CandidateID() != "" {
		t.Fatalf("initial LinkID=%d CandidateID=%q, want 0 and empty", meta.LinkID(), meta.CandidateID())
	}
	if meta.Capabilities() != caps {
		t.Fatalf("Capabilities() = %+v, want %+v", meta.Capabilities(), caps)
	}
	if got := meta.Local().Attributes["iface"]; got != "eth0" {
		t.Fatalf("Local().Attributes[iface] = %q, want eth0", got)
	}
	if got := meta.ImmediateRemote(); got.Value != "192.0.2.10:5000" || got.Attributes["hop"] != "direct" {
		t.Fatalf("ImmediateRemote() = %+v, want original unmutated endpoint", got)
	}

	// Mutating returned EndpointDesc maps must not affect internal state.
	gotImm := meta.ImmediateRemote()
	gotImm.Attributes["hop"] = "caller-tampered"
	if meta.ImmediateRemote().Attributes["hop"] != "direct" {
		t.Fatalf("ImmediateRemote() map was not isolated on read")
	}

	// Structural check: LinkMeta exposes no exported fields or ImmediateRemote mutator.
	rt := reflect.TypeOf(model.LinkMeta{})
	for i := 0; i < rt.NumField(); i++ {
		if rt.Field(i).IsExported() {
			t.Fatalf("LinkMeta has unexpected exported field %q", rt.Field(i).Name)
		}
	}
	pt := reflect.TypeOf(meta)
	for i := 0; i < pt.NumMethod(); i++ {
		name := pt.Method(i).Name
		if strings.Contains(name, "SetImmediate") || strings.Contains(name, "SetLinkID") ||
			strings.Contains(name, "SetCandidateID") || strings.Contains(name, "AddTags") {
			t.Fatalf("LinkMeta exposes restricted/forbidden mutator %q", name)
		}
	}

	// With no observations, EffectiveRemote returns ImmediateRemote.
	if got := meta.EffectiveRemote(); got.Value != "192.0.2.10:5000" {
		t.Fatalf("EffectiveRemote() with no obs = %q, want 192.0.2.10:5000", got.Value)
	}
	if obs := meta.Observations(); obs != nil {
		t.Fatalf("Observations() when empty = %v, want nil", obs)
	}

	// Unverified observation MUST NOT affect EffectiveRemote().
	unverifiedEP := model.EndpointDesc{
		Kind:       model.EndpointKindIP,
		Value:      "198.51.100.99:9999",
		Attributes: map[string]string{"spoofed": "true"},
	}
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       unverifiedEP,
		Verified:       false,
		VerifierPlugin: "decorator.xff",
		ObservedAt:     time.Unix(100, 0),
		Note:           "untrusted hop",
	})
	if got := meta.EffectiveRemote(); got.Value != "192.0.2.10:5000" {
		t.Fatalf("EffectiveRemote() after unverified obs = %q, want ImmediateRemote", got.Value)
	}

	// First verified observation (trusted proxy hop 1) updates EffectiveRemote.
	hop1Attrs := map[string]string{"proxy": "1"}
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint: model.EndpointDesc{
			Kind:       model.EndpointKindIP,
			Value:      "203.0.113.10:40001",
			Attributes: hop1Attrs,
		},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
		ObservedAt:     time.Unix(200, 0),
	})
	hop1Attrs["proxy"] = "mutated"
	if got := meta.EffectiveRemote(); got.Value != "203.0.113.10:40001" || got.Attributes["proxy"] != "1" {
		t.Fatalf("EffectiveRemote() after verified hop 1 = %+v, want 203.0.113.10:40001", got)
	}
	// ImmediateRemote remains unchanged forever.
	if got := meta.ImmediateRemote(); got.Value != "192.0.2.10:5000" {
		t.Fatalf("ImmediateRemote() changed after observation: %q", got.Value)
	}

	// Another unverified observation after a verified one is ignored by EffectiveRemote.
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.77:7777"},
		Verified:       false,
		VerifierPlugin: "decorator.xff",
		ObservedAt:     time.Unix(250, 0),
	})
	if got := meta.EffectiveRemote(); got.Value != "203.0.113.10:40001" {
		t.Fatalf("EffectiveRemote() changed by trailing unverified obs: %q", got.Value)
	}

	// Second verified observation (trusted chain hop 2) becomes the latest EffectiveRemote.
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.50:54321"},
		Verified:       true,
		VerifierPlugin: "decorator.xff",
		ObservedAt:     time.Unix(300, 0),
	})
	if got := meta.EffectiveRemote(); got.Value != "203.0.113.50:54321" {
		t.Fatalf("EffectiveRemote() after verified hop 2 = %q, want 203.0.113.50:54321", got.Value)
	}

	// Observations() returns a deep copy in append order.
	obsCopy := meta.Observations()
	if len(obsCopy) != 4 {
		t.Fatalf("len(Observations()) = %d, want 4", len(obsCopy))
	}
	obsCopy[0].Verified = true
	obsCopy[0].Endpoint.Value = "tampered"
	obsCopy[1].Endpoint.Attributes["proxy"] = "tampered"
	obsCopy[3].Verified = false

	obsAgain := meta.Observations()
	if obsAgain[0].Verified || obsAgain[0].Endpoint.Value != "198.51.100.99:9999" {
		t.Fatalf("Observations()[0] mutated via returned slice copy: %+v", obsAgain[0])
	}
	if obsAgain[1].Endpoint.Attributes["proxy"] != "1" {
		t.Fatalf("Observations()[1] attributes mutated via returned slice copy")
	}
	if !obsAgain[3].Verified {
		t.Fatalf("Observations()[3] mutated via returned slice copy")
	}
}

func TestLinkMeta_ClaimsAndConcurrency(t *testing.T) {
	meta := model.NewLinkMeta(
		model.DirectionOutbound,
		"cand-1",
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://a"},
		model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://b"},
		model.LinkCapabilities{NativeReliability: model.ReliabilityOrderedStream, MaxFrameBytes: 65535},
	)

	if v, ok := meta.Claim("transport.ws.headers"); ok || v != nil {
		t.Fatalf("missing Claim returned (%v, %v), want (nil, false)", v, ok)
	}
	meta.SetClaim("transport.ws.headers", "v1")
	meta.SetClaim("transport.ws.headers", "v2")
	if v, ok := meta.Claim("transport.ws.headers"); !ok || v != "v2" {
		t.Fatalf("Claim after overwrite = (%v, %v), want (v2, true)", v, ok)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				meta.AppendObservation(model.ObservedEndpoint{
					Endpoint:   model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.1:1000"},
					Verified:   j%2 == 0,
					ObservedAt: time.Now(),
				})
				meta.SetClaim("test.key", id*100+j)
				_ = meta.EffectiveRemote()
				_ = meta.Observations()
				_ = meta.ImmediateRemote()
				_, _ = meta.Claim("test.key")
			}
		}(i)
	}
	wg.Wait()
}

func TestEndpointDesc_TryAddrAndString(t *testing.T) {
	cases := []struct {
		name       string
		ep         model.EndpointDesc
		wantAP     string
		wantAPOK   bool
		wantAddr   string
		wantAddrOK bool
		wantStr    string
	}{
		{
			name:       "ipv4 with port",
			ep:         model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10:17000", Transport: "tcp"},
			wantAP:     "203.0.113.10:17000",
			wantAPOK:   true,
			wantAddr:   "203.0.113.10",
			wantAddrOK: true,
			wantStr:    "tcp:203.0.113.10:17000",
		},
		{
			name:       "ipv6 with port",
			ep:         model.EndpointDesc{Kind: model.EndpointKindIP, Value: "[2001:db8::1]:17000", Transport: "udp"},
			wantAP:     "[2001:db8::1]:17000",
			wantAPOK:   true,
			wantAddr:   "2001:db8::1",
			wantAddrOK: true,
			wantStr:    "udp:[2001:db8::1]:17000",
		},
		{
			name:       "bare ipv4",
			ep:         model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.10"},
			wantAPOK:   false,
			wantAddr:   "203.0.113.10",
			wantAddrOK: true,
			wantStr:    "ip:203.0.113.10",
		},
		{
			name:       "bare ipv6",
			ep:         model.EndpointDesc{Kind: model.EndpointKindIP, Value: "2001:db8::1"},
			wantAPOK:   false,
			wantAddr:   "2001:db8::1",
			wantAddrOK: true,
			wantStr:    "ip:2001:db8::1",
		},
		{
			name:       "invalid ip value",
			ep:         model.EndpointDesc{Kind: model.EndpointKindIP, Value: "not-an-ip:1234"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "ip:not-an-ip:1234",
		},
		{
			name:       "hostport containing ip-like string must fail TryAddr",
			ep:         model.EndpointDesc{Kind: model.EndpointKindHostPort, Value: "203.0.113.10:17000"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "hostport:203.0.113.10:17000",
		},
		{
			name:       "hostport domain",
			ep:         model.EndpointDesc{Kind: model.EndpointKindHostPort, Value: "line1.example.com:7001", Transport: "tcp"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "tcp:line1.example.com:7001",
		},
		{
			name:       "url endpoint",
			ep:         model.EndpointDesc{Kind: model.EndpointKindURL, Value: "wss://cdn.example.com/tunnel", Transport: "ws"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "ws:wss://cdn.example.com/tunnel",
		},
		{
			name:       "loopback endpoint",
			ep:         model.EndpointDesc{Kind: model.EndpointKindLoopback, Value: "inproc://host-main"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "loopback:inproc://host-main",
		},
		{
			name:       "unix endpoint",
			ep:         model.EndpointDesc{Kind: model.EndpointKindUnix, Value: "/run/user/1000/cwm.sock"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "unix:/run/user/1000/cwm.sock",
		},
		{
			name:       "relay endpoint",
			ep:         model.EndpointDesc{Kind: model.EndpointKindRelay, Value: "relay://anchor/nodeB"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "relay:relay://anchor/nodeB",
		},
		{
			name:       "opaque endpoint",
			ep:         model.EndpointDesc{Kind: model.EndpointKindOpaque, Value: "1.2.3.4"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "opaque:1.2.3.4",
		},
		{
			name:       "empty kind and transport",
			ep:         model.EndpointDesc{Value: "raw"},
			wantAPOK:   false,
			wantAddrOK: false,
			wantStr:    "raw",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ap, apOK := tc.ep.TryAddrPort()
			if apOK != tc.wantAPOK {
				t.Fatalf("TryAddrPort() ok = %v, want %v (ap=%v)", apOK, tc.wantAPOK, ap)
			}
			if tc.wantAPOK && ap != netip.MustParseAddrPort(tc.wantAP) {
				t.Fatalf("TryAddrPort() = %v, want %s", ap, tc.wantAP)
			}

			addr, addrOK := tc.ep.TryAddr()
			if addrOK != tc.wantAddrOK {
				t.Fatalf("TryAddr() ok = %v, want %v (addr=%v)", addrOK, tc.wantAddrOK, addr)
			}
			if tc.wantAddrOK && addr != netip.MustParseAddr(tc.wantAddr) {
				t.Fatalf("TryAddr() = %v, want %s", addr, tc.wantAddr)
			}

			if got := tc.ep.String(); got != tc.wantStr {
				t.Fatalf("String() = %q, want %q", got, tc.wantStr)
			}
		})
	}
}

func TestMetaaccess_InternalOnlyIsolation(t *testing.T) {
	// Verify via `go list` that core/internal/metaaccess resides under core/internal.
	listCmd := exec.Command("go", "list", "-f", "{{.ImportPath}}", "ConnectWithMe/core/internal/metaaccess")
	out, err := listCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list metaaccess failed: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "ConnectWithMe/core/internal/metaaccess" {
		t.Fatalf("unexpected import path %q", got)
	}

	// Verify that an external package outside core/ fails compilation when importing core/internal/metaaccess.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	rootGoMod, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read root go.mod: %v", err)
	}
	goDirective := "go 1.26"
	for _, line := range strings.Split(string(rootGoMod), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "go ") {
			goDirective = trimmed
			break
		}
	}

	tmpDir := t.TempDir()
	goMod := "module external_probe\n\n" + goDirective + "\n\nrequire ConnectWithMe v0.0.0\n\nreplace ConnectWithMe => " + repoRoot + "\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatalf("write temp go.mod: %v", err)
	}
	src := "package external_probe\n\nimport _ \"ConnectWithMe/core/internal/metaaccess\"\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "probe.go"), []byte(src), 0o600); err != nil {
		t.Fatalf("write temp probe.go: %v", err)
	}

	buildCmd := exec.Command("go", "build", ".")
	buildCmd.Dir = tmpDir
	buildOut, buildErr := buildCmd.CombinedOutput()
	if buildErr == nil {
		t.Fatalf("expected external package importing core/internal/metaaccess to fail build, but it succeeded")
	}
	if !strings.Contains(string(buildOut), "internal package") {
		t.Fatalf("expected internal package compiler error, got:\n%s", buildOut)
	}
}

func TestLinkMeta_MarshalJSONReadOnly(t *testing.T) {
	var nilMeta *model.LinkMeta
	nilRaw, err := json.Marshal(nilMeta)
	if err != nil {
		t.Fatalf("json.Marshal(nilMeta): %v", err)
	}
	if string(nilRaw) != "null" {
		t.Fatalf("json.Marshal(nilMeta) = %s, want null", nilRaw)
	}

	meta := model.NewLinkMeta(
		model.DirectionInbound,
		"in-tcp",
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:17001", Transport: "tcp"},
		model.EndpointDesc{Kind: model.EndpointKindIP, Value: "127.0.0.1:50000", Transport: "tcp"},
		model.LinkCapabilities{
			NativeReliability: model.ReliabilityOrderedStream,
			MaxFrameBytes:     65535,
			CostWeight:        100,
		},
	)
	meta.SetClaim("transport.ws.http_headers", map[string]string{"Authorization": "Bearer secret-token"})
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.99:9999"},
		Verified:       false,
		VerifierPlugin: "decorator.http_forwarded",
		ObservedAt:     time.Unix(100, 0),
		Note:           "spoofed-header",
	})
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "203.0.113.45:61020", Transport: "tcp"},
		Verified:       true,
		VerifierPlugin: "decorator.proxy_protocol",
		ObservedAt:     time.Unix(200, 0),
	})
	meta.AppendObservation(model.ObservedEndpoint{
		Endpoint:       model.EndpointDesc{Kind: model.EndpointKindIP, Value: "198.51.100.88:8888"},
		Verified:       false,
		VerifierPlugin: "decorator.http_forwarded",
		ObservedAt:     time.Unix(300, 0),
	})

	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("json.Marshal(meta): %v", err)
	}
	s := string(raw)
	if strings.Contains(s, "secret-token") || strings.Contains(s, "claims") || strings.Contains(s, "198.51.100.99") || strings.Contains(s, "198.51.100.88") {
		t.Fatalf("MarshalJSON leaked claims or unverified observations: %s", s)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded["source_id"] != "in-tcp" {
		t.Fatalf("source_id = %v, want in-tcp", decoded["source_id"])
	}
	imm := decoded["immediate_remote"].(map[string]any)
	if imm["value"] != "127.0.0.1:50000" {
		t.Fatalf("immediate_remote.value = %v, want 127.0.0.1:50000", imm["value"])
	}
	eff := decoded["effective_remote"].(map[string]any)
	if eff["value"] != "203.0.113.45:61020" {
		t.Fatalf("effective_remote.value = %v, want 203.0.113.45:61020", eff["value"])
	}

	// Ensure LinkMeta does not implement json.Unmarshaler (remains strictly immutable).
	if _, ok := any(meta).(json.Unmarshaler); ok {
		t.Fatalf("LinkMeta must not implement json.Unmarshaler")
	}
}
