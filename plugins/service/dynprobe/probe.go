package dynprobe

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

type probeResult struct {
	matched  bool
	port     int
	addr     string
	captures map[string]string
}

func (pc *parsedConfig) expectsResponse() bool {
	return pc.expectRegex != nil || len(pc.expectHexPrefix) > 0
}

func (pc *parsedConfig) matchResponse(resp []byte) (bool, map[string]string) {
	if len(pc.expectHexPrefix) > 0 {
		if !bytes.HasPrefix(resp, pc.expectHexPrefix) {
			return false, nil
		}
	}
	var captures map[string]string
	if pc.expectRegex != nil {
		m := pc.expectRegex.FindSubmatch(resp)
		if m == nil {
			return false, nil
		}
		names := pc.expectRegex.SubexpNames()
		for i, name := range names {
			if i > 0 && name != "" && i < len(m) {
				if captures == nil {
					captures = make(map[string]string)
				}
				captures[name] = string(m[i])
			}
		}
	}
	return true, captures
}

// probePort probes a single port on pc.raw.Host using the configured strategy.
func (pc *parsedConfig) probePort(ctx context.Context, port int) probeResult {
	addr := net.JoinHostPort(pc.raw.Host, strconv.Itoa(port))
	timeout := pc.raw.ProbeTimeout.AsDuration()
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch pc.raw.Strategy {
	case StrategyTCPConnect:
		return pc.probeTCP(probeCtx, port, addr, timeout)
	case StrategyUDPProbe:
		return pc.probeUDP(probeCtx, port, addr, timeout)
	default:
		return probeResult{}
	}
}

func (pc *parsedConfig) probeTCP(ctx context.Context, port int, addr string, timeout time.Duration) probeResult {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return probeResult{}
	}
	defer func() { _ = conn.Close() }()

	if !pc.hasSendPayload && !pc.expectsResponse() {
		return probeResult{matched: true, port: port, addr: addr}
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if pc.hasSendPayload && len(pc.sendPayload) > 0 {
		if _, err := conn.Write(pc.sendPayload); err != nil {
			return probeResult{}
		}
	}

	if !pc.expectsResponse() {
		return probeResult{matched: true, port: port, addr: addr}
	}

	buf := make([]byte, 0, min(pc.raw.ReadLimit, 4096))
	tmp := make([]byte, min(pc.raw.ReadLimit, 2048))
	for len(buf) < pc.raw.ReadLimit {
		remaining := pc.raw.ReadLimit - len(buf)
		chunk := tmp
		if remaining < len(chunk) {
			chunk = chunk[:remaining]
		}
		n, err := conn.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			// Fail fast if hex prefix already cannot match.
			if len(pc.expectHexPrefix) > 0 && len(buf) >= len(pc.expectHexPrefix) && !bytes.HasPrefix(buf, pc.expectHexPrefix) {
				return probeResult{}
			}
			if ok, captures := pc.matchResponse(buf); ok {
				return probeResult{matched: true, port: port, addr: addr, captures: captures}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
	}

	if ok, captures := pc.matchResponse(buf); ok {
		return probeResult{matched: true, port: port, addr: addr, captures: captures}
	}
	return probeResult{}
}

func (pc *parsedConfig) probeUDP(ctx context.Context, port int, addr string, timeout time.Duration) probeResult {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return probeResult{}
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	payload := pc.sendPayload
	if payload == nil {
		payload = []byte{}
	}
	if _, err := conn.Write(payload); err != nil {
		return probeResult{}
	}

	buf := make([]byte, pc.raw.ReadLimit)
	n, err := conn.Read(buf)
	if err != nil {
		return probeResult{}
	}

	resp := buf[:n]
	if ok, captures := pc.matchResponse(resp); ok {
		return probeResult{matched: true, port: port, addr: addr, captures: captures}
	}
	return probeResult{}
}

// scanRange scans [startPort, endPort] in deterministic ascending waves of MaxConcurrency,
// skipping skipPort (if > 0) and returning the lowest matching port.
func (pc *parsedConfig) scanRange(ctx context.Context, skipPort int) probeResult {
	if pc.startPort == pc.endPort {
		if pc.startPort == skipPort {
			return probeResult{}
		}
		return pc.probePort(ctx, pc.startPort)
	}

	conc := pc.raw.MaxConcurrency
	if conc < 1 {
		conc = 1
	}

	for waveStart := pc.startPort; waveStart <= pc.endPort; waveStart += conc {
		if ctx.Err() != nil {
			return probeResult{}
		}
		waveEnd := waveStart + conc - 1
		if waveEnd > pc.endPort {
			waveEnd = pc.endPort
		}

		waveSize := waveEnd - waveStart + 1
		results := make([]probeResult, waveSize)
		var wg sync.WaitGroup
		for i := 0; i < waveSize; i++ {
			port := waveStart + i
			if port == skipPort {
				continue
			}
			wg.Add(1)
			go func(idx, p int) {
				defer wg.Done()
				results[idx] = pc.probePort(ctx, p)
			}(i, port)
		}
		wg.Wait()

		for _, r := range results {
			if r.matched {
				return r
			}
		}
	}
	return probeResult{}
}
