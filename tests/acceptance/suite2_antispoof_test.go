package acceptance_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/runtime"
	"ConnectWithMe/core/schema"
	noiseauth "ConnectWithMe/plugins/auth/noise"
	"ConnectWithMe/plugins/decorator/httpforwarded"
	"ConnectWithMe/plugins/decorator/ipacl"
	"ConnectWithMe/plugins/decorator/proxyproto"
	"ConnectWithMe/plugins/transport/tcp"
	"ConnectWithMe/plugins/transport/ws"
)

func newTCPAuthPair(
	t *testing.T,
	decs []contract.LinkDecoratorPlugin,
) (srvRT *runtime.NetworkRuntime, cliRT *runtime.NetworkRuntime, srvAddr string, cliConn contract.CandidateConnector, acceptCh chan acceptResult, cleanup func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	hostID := newNoiseNodeIdentity(t, "host", true)
	cliID := newNoiseNodeIdentity(t, "client", false)

	srvAuth := newNoiseAuth(t, "srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 3*time.Second)
	cliAuth := newNoiseAuth(t, "cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

	srvRT = runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "srv",
		Auth:           srvAuth,
		ConfirmTimeout: 3 * time.Second,
	})
	cliRT = runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
		ID:             "cli",
		Auth:           cliAuth,
		ConfirmTimeout: 3 * time.Second,
	})
	cliOB := newDirectOutbound(t, "cli")
	cliRT.AddOutbound("direct", cliOB)

	ln := tcp.New()
	if err := ln.Provision(contract.ProvisionContext{InstanceID: "tcp-in"}, &tcp.ListenerConfig{
		Listen:  "127.0.0.1:0",
		NoDelay: true,
	}); err != nil {
		t.Fatalf("tcp listener Provision: %v", err)
	}
	ln.BindNetworkHost(srvRT.Host)

	acceptCh = make(chan acceptResult, 8)
	if err := ln.Listen(ctx, func(linkCtx context.Context, link contract.RawLink) {
		pl, sess, err := srvRT.AcceptInbound(linkCtx, link, decs, nil)
		acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
	}); err != nil {
		t.Fatalf("tcp Listen: %v", err)
	}

	dialer := tcp.New()
	dialer.BindNetworkHost(cliRT.Host)
	conn, ok := dialer.Connector(tcp.PluginType)
	if !ok {
		t.Fatal("missing transport.tcp connector")
	}

	return srvRT, cliRT, ln.Addr().String(), conn, acceptCh, func() {
		cancel()
		_ = ln.Close()
		_ = srvRT.Stop(context.Background())
		_ = cliRT.Stop(context.Background())
	}
}

func makeIPACL(t *testing.T, allow, deny []string) *ipacl.Plugin {
	t.Helper()
	p := ipacl.New()
	cfg := &ipacl.Config{NonIPPolicy: ipacl.NonIPPolicyDeny}
	if len(allow) > 0 {
		cfg.AllowCIDRs = mustCIDRList(t, allow...)
	}
	if len(deny) > 0 {
		cfg.DenyCIDRs = mustCIDRList(t, deny...)
	}
	if err := p.Provision(contract.ProvisionContext{InstanceID: "ipacl"}, cfg); err != nil {
		t.Fatalf("ip_acl Provision: %v", err)
	}
	return p
}

func makeProxyProto(t *testing.T, trusted []string, untrustedAction string, requireHdr bool) *proxyproto.Plugin {
	t.Helper()
	p := proxyproto.New()
	cfg := &proxyproto.Config{
		TrustedCIDRs:    mustCIDRList(t, trusted...),
		UntrustedAction: untrustedAction,
		RequireHeader:   requireHdr,
		ReadTimeout:     schema.Duration(2 * time.Second),
	}
	if err := p.Provision(contract.ProvisionContext{InstanceID: "proxy"}, cfg); err != nil {
		t.Fatalf("proxy_protocol Provision: %v", err)
	}
	return p
}

func makeHTTPForwarded(t *testing.T, trusted []string, untrustedAction string, priority []string) *httpforwarded.Plugin {
	t.Helper()
	p := httpforwarded.New()
	cfg := &httpforwarded.Config{
		TrustedCIDRs:    mustCIDRList(t, trusted...),
		UntrustedAction: untrustedAction,
		HeaderPriority:  priority,
	}
	if err := p.Provision(contract.ProvisionContext{InstanceID: "httpfwd"}, cfg); err != nil {
		t.Fatalf("http_forwarded Provision: %v", err)
	}
	return p
}

// prependStreamWrapper writes a prefix header once on the outbound stream before the Link Preface.
type prependStreamRawLink struct {
	contract.RawLink
	prefix []byte
}

func (l *prependStreamRawLink) Stream() contract.RawStream {
	return &prependOnceStream{RawStream: l.RawLink.Stream(), prefix: l.prefix}
}

type prependOnceStream struct {
	contract.RawStream
	mu     sync.Mutex
	prefix []byte
}

func (s *prependOnceStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	if len(s.prefix) > 0 {
		combined := make([]byte, len(s.prefix)+len(p))
		copy(combined, s.prefix)
		copy(combined[len(s.prefix):], p)
		s.prefix = nil
		s.mu.Unlock()
		n, err := s.RawStream.Write(combined)
		if err != nil {
			return 0, err
		}
		if n <= len(combined)-len(p) {
			return 0, nil
		}
		return len(p), nil
	}
	s.mu.Unlock()
	return s.RawStream.Write(p)
}

func TestSuite2_ProxyProtocolPositiveV1AndV2(t *testing.T) {
	cases := []struct {
		name         string
		hdr          []byte
		wantClientEP string
	}{
		{
			name:         "PROXY v1 TCP4",
			hdr:          buildHAProxyV1("TCP4", "198.51.100.42", "127.0.0.1", 54321, 17001),
			wantClientEP: "198.51.100.42:54321",
		},
		{
			name:         "PROXY v2 IPv4",
			hdr:          buildHAProxyV2(netip.MustParseAddr("203.0.113.88"), netip.MustParseAddr("127.0.0.1"), 44444, 17001),
			wantClientEP: "203.0.113.88:44444",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// Chain: ip_acl (hop check) -> proxy_protocol (trusted 127.0.0.0/8) -> ip_acl (real client allowed)
			decs := []contract.LinkDecoratorPlugin{
				makeIPACL(t, []string{"127.0.0.0/8"}, nil),
				makeProxyProto(t, []string{"127.0.0.0/8"}, proxyproto.ActionReject, true),
				makeIPACL(t, []string{"198.51.100.0/24", "203.0.113.0/24"}, nil),
			}
			srvRT, cliRT, srvAddr, conn, acceptCh, cleanup := newTCPAuthPair(t, decs)
			defer cleanup()

			evCh, unsub := cliRT.Host.SubscribeEvents(contract.EventObservedEndpoint)
			defer unsub()

			raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			wrapped := &prependStreamRawLink{RawLink: raw, prefix: tc.hdr}

			outPL, _, err := cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "c1", wrapped, nil, "")
			if err != nil {
				t.Fatalf("EstablishOutbound: %v", err)
			}
			defer outPL.Carrier.Close()

			inDone := make(chan error, 1)
			var res acceptResult
			go func() {
				res = <-acceptCh
				inDone <- res.err
			}()
			// Wait for responder after sending confirm frame
			b := model.AcquireBuffer(7)
			copy(b.Bytes(), "CONFIRM")
			if err := outPL.Carrier.SendFrame(ctx, b); err != nil {
				t.Fatalf("SendFrame confirm: %v", err)
			}
			select {
			case err := <-inDone:
				if err != nil {
					t.Fatalf("AcceptInbound: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for AcceptInbound")
			}
			defer res.pl.Carrier.Close()

			if got := res.pl.Meta.EffectiveRemote().Value; got != tc.wantClientEP {
				t.Fatalf("responder EffectiveRemote() = %q, want %q", got, tc.wantClientEP)
			}
			if imm := res.pl.Meta.ImmediateRemote().Value; imm == tc.wantClientEP {
				t.Fatalf("ImmediateRemote() must remain immediate socket hop, got %q", imm)
			}

			// Initiator must receive EventObservedEndpoint reflecting the extracted real client IP.
			select {
			case ev := <-evCh:
				oe := ev.Data.(contract.ObservedEndpointEvent)
				if oe.Endpoint.Value != tc.wantClientEP {
					t.Fatalf("initiator observed_remote = %q, want %q", oe.Endpoint.Value, tc.wantClientEP)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for EventObservedEndpoint")
			}
		})
	}
}

func TestSuite2_ProxyProtocolNegativeUntrustedAndMissingHeader(t *testing.T) {
	t.Run("untrusted hop with untrusted_action=reject rejects spoofed v1 and v2", func(t *testing.T) {
		for _, hdr := range [][]byte{
			buildHAProxyV1("TCP4", "198.51.100.42", "127.0.0.1", 55555, 17001),
			buildHAProxyV2(netip.MustParseAddr("203.0.113.88"), netip.MustParseAddr("127.0.0.1"), 44444, 17001),
		} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			// 127.0.0.1 is NOT in trusted_cidrs (10.99.0.0/16)
			decs := []contract.LinkDecoratorPlugin{
				makeProxyProto(t, []string{"10.99.0.0/16"}, proxyproto.ActionReject, true),
			}
			srvRT, cliRT, srvAddr, conn, acceptCh, cleanup := newTCPAuthPair(t, decs)

			raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			_, _, outErr := cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "c1", &prependStreamRawLink{RawLink: raw, prefix: hdr}, nil, "")
			if outErr == nil {
				t.Fatal("expected EstablishOutbound to fail when untrusted proxy rejected")
			}

			res := <-acceptCh
			if !errors.Is(res.err, contract.ErrUntrustedProxySource) {
				t.Fatalf("AcceptInbound err = %v, want ErrUntrustedProxySource", res.err)
			}
			if len(srvRT.Sessions()) != 0 {
				t.Fatalf("expected 0 sessions on server, got %d", len(srvRT.Sessions()))
			}
			cleanup()
			cancel()
		}
	})

	t.Run("untrusted hop with untrusted_action=ignore ignores spoofed header", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var capturedMeta *model.LinkMeta
		spyDec := &captureMetaDecorator{onDecorate: func(m *model.LinkMeta) { capturedMeta = m }}

		decs := []contract.LinkDecoratorPlugin{
			makeProxyProto(t, []string{"10.99.0.0/16"}, proxyproto.ActionIgnore, true),
			spyDec,
		}
		srvRT, cliRT, srvAddr, conn, acceptCh, cleanup := newTCPAuthPair(t, decs)
		defer cleanup()

		raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		spoofHdr := buildHAProxyV1("TCP4", "198.51.100.42", "127.0.0.1", 55555, 17001)
		_, _, outErr := cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "c1", &prependStreamRawLink{RawLink: raw, prefix: spoofHdr}, nil, "")
		if outErr == nil {
			t.Fatal("expected EstablishOutbound to fail due to unstripped spoofed PROXY header corrupting preface")
		}

		res := <-acceptCh
		if res.err == nil {
			t.Fatal("expected AcceptInbound error")
		}
		if capturedMeta == nil {
			t.Fatal("expected spy decorator to run")
		}
		if got := capturedMeta.EffectiveRemote().Value; strings.HasPrefix(got, "198.51.100.42") {
			t.Fatalf("EffectiveRemote() accepted spoofed IP %q under untrusted_action=ignore", got)
		}
		if len(capturedMeta.Observations()) != 0 {
			t.Fatalf("expected 0 observations under untrusted_action=ignore, got %+v", capturedMeta.Observations())
		}
	})

	t.Run("trusted hop missing PROXY header when require_header=true rejects", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		decs := []contract.LinkDecoratorPlugin{
			makeProxyProto(t, []string{"127.0.0.0/8"}, proxyproto.ActionReject, true),
		}
		srvRT, cliRT, srvAddr, conn, acceptCh, cleanup := newTCPAuthPair(t, decs)
		defer cleanup()

		raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		// No PROXY header sent; starts directly with Link Preface "CWM1"
		_, _, outErr := cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "c1", raw, nil, "")
		if outErr == nil {
			t.Fatal("expected EstablishOutbound to fail when required PROXY header is missing")
		}
		res := <-acceptCh
		if res.err == nil {
			t.Fatal("expected AcceptInbound to reject missing PROXY header when require_header=true")
		}
		if len(srvRT.Sessions()) != 0 {
			t.Fatalf("expected 0 sessions, got %d", len(srvRT.Sessions()))
		}
	})

	t.Run("ip_acl after proxy_protocol denies spoofed/banned extracted client IP", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		decs := []contract.LinkDecoratorPlugin{
			makeProxyProto(t, []string{"127.0.0.0/8"}, proxyproto.ActionReject, true),
			makeIPACL(t, nil, []string{"198.51.100.0/24"}),
		}
		srvRT, cliRT, srvAddr, conn, acceptCh, cleanup := newTCPAuthPair(t, decs)
		defer cleanup()

		raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &tcp.DialSpec{Address: srvAddr}, nil)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		hdr := buildHAProxyV1("TCP4", "198.51.100.77", "127.0.0.1", 55555, 17001)
		_, _, outErr := cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "c1", &prependStreamRawLink{RawLink: raw, prefix: hdr}, nil, "")
		if outErr == nil {
			t.Fatal("expected ip_acl to deny extracted client IP")
		}
		res := <-acceptCh
		if res.err == nil {
			t.Fatal("expected AcceptInbound error from ip_acl deny")
		}
	})
}

func TestSuite2_HTTPForwardedOverWS_AntiSpoofing(t *testing.T) {
	setupWS := func(t *testing.T, decs []contract.LinkDecoratorPlugin) (*runtime.NetworkRuntime, *runtime.NetworkRuntime, string, contract.CandidateConnector, chan acceptResult, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())

		hostID := newNoiseNodeIdentity(t, "ws-host", true)
		cliID := newNoiseNodeIdentity(t, "ws-cli", false)

		srvAuth := newNoiseAuth(t, "ws-srv", hostID.KeyPath, nil, []noiseauth.PeerEntry{cliID.Entry}, 3*time.Second)
		cliAuth := newNoiseAuth(t, "ws-cli", cliID.KeyPath, []noiseauth.PeerEntry{hostID.Entry}, nil, 3*time.Second)

		srvRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "ws-srv",
			Auth:           srvAuth,
			ConfirmTimeout: 3 * time.Second,
		})
		cliRT := runtime.NewNetworkRuntime(runtime.NetworkRuntimeConfig{
			ID:             "ws-cli",
			Auth:           cliAuth,
			ConfirmTimeout: 3 * time.Second,
		})
		cliRT.AddOutbound("direct", newDirectOutbound(t, "ws-cli"))

		ln := ws.New()
		if err := ln.Provision(contract.ProvisionContext{InstanceID: "ws-in"}, &ws.ListenerConfig{
			Listen:           "127.0.0.1:0",
			Path:             "/cwm",
			HandshakeTimeout: schema.Duration(3 * time.Second),
			MaxMessageBytes:  65535,
		}); err != nil {
			t.Fatalf("ws Provision: %v", err)
		}
		ln.BindNetworkHost(srvRT.Host)

		acceptCh := make(chan acceptResult, 4)
		if err := ln.Listen(ctx, func(linkCtx context.Context, link contract.RawLink) {
			pl, sess, err := srvRT.AcceptInbound(linkCtx, link, decs, nil)
			acceptCh <- acceptResult{pl: pl, sess: sess, err: err}
		}); err != nil {
			t.Fatalf("ws Listen: %v", err)
		}

		dialer := ws.New()
		dialer.BindNetworkHost(cliRT.Host)
		conn, ok := dialer.Connector(ws.PluginType)
		if !ok {
			t.Fatal("missing transport.ws connector")
		}

		wsURL := "ws://" + ln.Addr().String() + "/cwm"
		return srvRT, cliRT, wsURL, conn, acceptCh, func() {
			cancel()
			_ = ln.Close()
			_ = srvRT.Stop(context.Background())
			_ = cliRT.Stop(context.Background())
		}
	}

	t.Run("multi-layer X-Forwarded-For and Forwarded right-to-left prevents client spoofing", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			headers map[string]string
			wantIP  string
		}{
			{
				name: "X-Forwarded-For skips trusted proxy 10.0.0.5 and ignores spoofed 6.6.6.6",
				headers: map[string]string{
					"X-Forwarded-For": "6.6.6.6, 198.51.100.77, 10.0.0.5",
				},
				wantIP: "198.51.100.77",
			},
			{
				name: "RFC 7239 Forwarded skips trusted proxy and ignores spoofed 6.6.6.6",
				headers: map[string]string{
					"Forwarded": `for=6.6.6.6;proto=https, for=203.0.113.99, for="10.0.0.8:443"`,
				},
				wantIP: "203.0.113.99",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				decs := []contract.LinkDecoratorPlugin{
					makeHTTPForwarded(t, []string{"127.0.0.0/8", "10.0.0.0/8"}, httpforwarded.ActionReject, nil),
				}
				srvRT, cliRT, wsURL, conn, acceptCh, cleanup := setupWS(t, decs)
				defer cleanup()

				evCh, unsub := cliRT.Host.SubscribeEvents(contract.EventObservedEndpoint)
				defer unsub()

				raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &ws.DialSpec{URL: wsURL}, &ws.LocalOptions{
					Headers: tc.headers,
				})
				if err != nil {
					t.Fatalf("ws Connect: %v", err)
				}
				outPL, _, err := cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "ws1", raw, nil, "")
				if err != nil {
					t.Fatalf("EstablishOutbound: %v", err)
				}
				defer outPL.Carrier.Close()

				b := model.AcquireBuffer(7)
				copy(b.Bytes(), "CONFIRM")
				if err := outPL.Carrier.SendFrame(ctx, b); err != nil {
					t.Fatalf("SendFrame confirm: %v", err)
				}

				res := <-acceptCh
				if res.err != nil {
					t.Fatalf("AcceptInbound: %v", res.err)
				}
				defer res.pl.Carrier.Close()

				if got := res.pl.Meta.EffectiveRemote().Value; got != tc.wantIP {
					t.Fatalf("EffectiveRemote() = %q, want %q", got, tc.wantIP)
				}

				select {
				case ev := <-evCh:
					oe := ev.Data.(contract.ObservedEndpointEvent)
					if oe.Endpoint.Value != tc.wantIP {
						t.Fatalf("observed_remote = %q, want %q", oe.Endpoint.Value, tc.wantIP)
					}
				case <-ctx.Done():
					t.Fatal("timed out waiting for EventObservedEndpoint")
				}
			})
		}
	})

	t.Run("untrusted hop with XFF reject fails and ignore leaves EffectiveRemote unchanged", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Reject mode when 127.0.0.1 is untrusted
		decsReject := []contract.LinkDecoratorPlugin{
			makeHTTPForwarded(t, []string{"10.99.0.0/16"}, httpforwarded.ActionReject, nil),
		}
		srvRT, cliRT, wsURL, conn, acceptCh, cleanup := setupWS(t, decsReject)
		raw, err := conn.Connect(ctx, srvRT.Auth.LocalIdentity().NodeID, &ws.DialSpec{URL: wsURL}, &ws.LocalOptions{
			Headers: map[string]string{"X-Forwarded-For": "6.6.6.6"},
		})
		if err != nil {
			t.Fatalf("ws Connect: %v", err)
		}
		_, _, _ = cliRT.EstablishOutbound(ctx, srvRT.Auth.LocalIdentity().NodeID, "ws-rej", raw, nil, "")
		res := <-acceptCh
		if !errors.Is(res.err, contract.ErrUntrustedProxySource) {
			t.Fatalf("expected ErrUntrustedProxySource, got %v", res.err)
		}
		cleanup()

		// Ignore mode when 127.0.0.1 is untrusted: ignores spoofed XFF, keeps immediate 127.0.0.1
		decsIgnore := []contract.LinkDecoratorPlugin{
			makeHTTPForwarded(t, []string{"10.99.0.0/16"}, httpforwarded.ActionIgnore, nil),
		}
		srvRT2, cliRT2, wsURL2, conn2, acceptCh2, cleanup2 := setupWS(t, decsIgnore)
		defer cleanup2()

		raw2, err := conn2.Connect(ctx, srvRT2.Auth.LocalIdentity().NodeID, &ws.DialSpec{URL: wsURL2}, &ws.LocalOptions{
			Headers: map[string]string{"X-Forwarded-For": "6.6.6.6"},
		})
		if err != nil {
			t.Fatalf("ws Connect2: %v", err)
		}
		outPL2, _, err := cliRT2.EstablishOutbound(ctx, srvRT2.Auth.LocalIdentity().NodeID, "ws-ign", raw2, nil, "")
		if err != nil {
			t.Fatalf("EstablishOutbound2: %v", err)
		}
		defer outPL2.Carrier.Close()

		b := model.AcquireBuffer(7)
		copy(b.Bytes(), "CONFIRM")
		_ = outPL2.Carrier.SendFrame(ctx, b)
		res2 := <-acceptCh2
		if res2.err != nil {
			t.Fatalf("AcceptInbound2: %v", res2.err)
		}
		defer res2.pl.Carrier.Close()

		if got := res2.pl.Meta.EffectiveRemote().Value; !strings.HasPrefix(got, "127.0.0.1:") {
			t.Fatalf("EffectiveRemote() = %q, want 127.0.0.1:<port> (spoofed XFF ignored)", got)
		}
	})
}

type captureMetaDecorator struct {
	onDecorate func(*model.LinkMeta)
}

func (d *captureMetaDecorator) Type() string { return "decorator.test_spy" }
func (d *captureMetaDecorator) Decorate(_ context.Context, link contract.RawLink) (contract.RawLink, error) {
	if d.onDecorate != nil && link != nil {
		d.onDecorate(link.Meta())
	}
	return link, nil
}
