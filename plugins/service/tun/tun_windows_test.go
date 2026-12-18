//go:build windows

package tun

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func TestSetupWindowsInterfaceDiagnostics(t *testing.T) {
	localCIDRs := []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}

	t.Run("skips_onlink_subnet_and_falls_back_to_set_route", func(t *testing.T) {
		var cmds []string
		runner := func(args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if strings.Contains(cmd, "add route prefix=192.168.50.0/24") {
				return []byte("The object already exists."), errors.New("exit status 1")
			}
			return []byte("Ok."), nil
		}

		routes := []netip.Prefix{
			netip.MustParsePrefix("10.99.0.0/24"),    // exact local on-link subnet -> skipped
			netip.MustParsePrefix("192.168.50.0/24"), // add fails -> set succeeds
		}
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		if err := setupWindowsInterfaceWithRunner("CWM", 1280, localCIDRs, routes, logger, runner); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		joined := strings.Join(cmds, "\n")
		if strings.Contains(joined, "prefix=10.99.0.0/24") {
			t.Fatalf("expected on-link local subnet route to be skipped, got:\n%s", joined)
		}
		if !strings.Contains(joined, "set route prefix=192.168.50.0/24") {
			t.Fatalf("expected fallback to set route, got:\n%s", joined)
		}
	})

	t.Run("surfaces_mtu_and_external_route_failures", func(t *testing.T) {
		runner := func(args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, "set subinterface") {
				return []byte("Access is denied."), errors.New("exit status 1")
			}
			if strings.Contains(cmd, "route prefix=192.168.99.0/24") {
				return []byte("Element not found."), errors.New("exit status 1")
			}
			return []byte("Ok."), nil
		}
		routes := []netip.Prefix{netip.MustParsePrefix("192.168.99.0/24")}
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		err := setupWindowsInterfaceWithRunner("CWM", 1280, localCIDRs, routes, logger, runner)
		if err == nil {
			t.Fatal("expected aggregated error for MTU and external route failures")
		}
		msg := err.Error()
		if !strings.Contains(msg, "set subinterface") || !strings.Contains(msg, "192.168.99.0/24") {
			t.Fatalf("expected actionable MTU and route errors, got: %v", err)
		}
	})

	t.Run("covered_local_peer_route_warns_without_breaking_autosetup", func(t *testing.T) {
		runner := func(args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, "route prefix=10.99.0.2/32") {
				return []byte("The route addition failed."), errors.New("exit status 1")
			}
			return []byte("Ok."), nil
		}
		routes := []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		if err := setupWindowsInterfaceWithRunner("CWM", 1280, localCIDRs, routes, logger, runner); err != nil {
			t.Fatalf("expected non-fatal warning for locally covered /32 route, got error: %v", err)
		}
		if !strings.Contains(logBuf.String(), "10.99.0.2/32") {
			t.Fatalf("expected warning log for failed /32 route, got:\n%s", logBuf.String())
		}
	})
}
