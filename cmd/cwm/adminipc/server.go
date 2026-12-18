package adminipc

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/runtime"
)

const defaultReloadTimeout = 15 * time.Second

// ErrReloadConflict is returned when an instance cannot accept a reload (e.g. shutting down).
var ErrReloadConflict = errors.New("adminipc: reload conflict")

// SnapshotProvider provides read-only runtime status snapshots for the local IPC server.
type SnapshotProvider interface {
	Snapshot() runtime.EngineSnapshot
}

// ReloadProvider triggers a validated live configuration reload.
type ReloadProvider interface {
	Reload(ctx context.Context, reason string) (contract.ConfigReloadedEvent, error)
}

// ServerOption configures optional capabilities on an adminipc Server.
type ServerOption func(*Server)

// WithReloadProvider enables authenticated POST /v1/reload handling.
func WithReloadProvider(rp ReloadProvider) ServerOption {
	return func(s *Server) {
		s.reloadProvider = rp
	}
}

// WithLogger attaches a structured slog.Logger to the adminipc Server.
func WithLogger(l *slog.Logger) ServerOption {
	return func(s *Server) {
		if l != nil {
			s.logger = l.With(slog.String("component", "adminipc"))
		}
	}
}

// InstanceRecord is persisted to instance-<pid>.json in RunDir for local discovery.
type InstanceRecord struct {
	PID       int       `json:"pid"`
	Addr      string    `json:"addr"`
	Token     string    `json:"token"`
	Profile   string    `json:"profile"`
	StartedAt time.Time `json:"started_at"`
}

// Server exposes a local loopback-only, Bearer-authenticated HTTP IPC endpoint.
type Server struct {
	provider       SnapshotProvider
	reloadProvider ReloadProvider
	logger         *slog.Logger
	token          string
	addr           string
	discoveryPath  string
	ln             net.Listener
	httpSrv        *http.Server

	closeMu sync.Mutex
	closed  bool
	wg      sync.WaitGroup
}

// RunDir returns the directory used for local instance discovery files.
func RunDir() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("adminipc: resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "cwm", "run"), nil
}

// Start binds 127.0.0.1:0, serves /v1/health and /v1/status, and writes instance-<pid>.json.
func Start(provider SnapshotProvider, profilePath string) (*Server, error) {
	return StartWithOptions(provider, profilePath)
}

// StartWithOptions binds 127.0.0.1:0 with optional capabilities (e.g. WithReloadProvider, WithLogger).
func StartWithOptions(provider SnapshotProvider, profilePath string, opts ...ServerOption) (*Server, error) {
	runDir, err := RunDir()
	if err != nil {
		return nil, err
	}
	return startWithRunDir(provider, profilePath, runDir, opts...)
}

func startWithRunDir(provider SnapshotProvider, profilePath string, runDir string, opts ...ServerOption) (*Server, error) {
	if provider == nil {
		return nil, errors.New("adminipc: nil SnapshotProvider")
	}

	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return nil, fmt.Errorf("adminipc: generate auth token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("adminipc: listen loopback: %w", err)
	}

	if err := os.MkdirAll(runDir, 0o700); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("adminipc: create run dir: %w", err)
	}
	_ = os.Chmod(runDir, 0o700)

	pid := os.Getpid()
	discoveryPath := filepath.Join(runDir, fmt.Sprintf("instance-%d.json", pid))

	s := &Server{
		provider:      provider,
		token:         token,
		addr:          ln.Addr().String(),
		discoveryPath: discoveryPath,
		ln:            ln,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/metrics", s.handleMetrics)
	mux.HandleFunc("/v1/reload", s.handleReload)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not found")
	})

	s.httpSrv = &http.Server{
		Handler:           s.authMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.httpSrv.Serve(ln)
	}()

	rec := InstanceRecord{
		PID:       pid,
		Addr:      s.addr,
		Token:     token,
		Profile:   profilePath,
		StartedAt: time.Now().UTC(),
	}
	if err := writeInstanceFileAtomic(runDir, discoveryPath, rec); err != nil {
		_ = s.Close(context.Background())
		return nil, err
	}

	if s.logger != nil {
		s.logger.Info("admin ipc listening", "local", s.addr, "reload_enabled", s.reloadProvider != nil)
	}
	return s, nil
}

// Addr returns the bound loopback TCP address (host:port).
func (s *Server) Addr() string {
	return s.addr
}

// DiscoveryPath returns the path to this instance's discovery JSON file.
func (s *Server) DiscoveryPath() string {
	return s.discoveryPath
}

// Close idempotently removes the discovery file and gracefully shuts down the HTTP server.
func (s *Server) Close(ctx context.Context) error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()

	var firstErr error
	if s.discoveryPath != "" {
		if err := os.Remove(s.discoveryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			firstErr = err
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if s.httpSrv != nil {
		if err := s.httpSrv.Shutdown(ctx); err != nil {
			_ = s.httpSrv.Close()
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	s.wg.Wait()
	if s.logger != nil {
		s.logger.Info("admin ipc stopped", "local", s.addr)
	}
	return firstErr
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			if s.logger != nil {
				s.logger.Warn("admin ipc rejected unauthorized request",
					"method", r.Method,
					"path", r.URL.Path,
					"remote", r.RemoteAddr,
					"reason", "missing_bearer")
			}
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		got := authHeader[len(prefix):]
		if len(got) != len(s.token) || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			if s.logger != nil {
				s.logger.Warn("admin ipc rejected unauthorized request",
					"method", r.Method,
					"path", r.URL.Path,
					"remote", r.RemoteAddr,
					"reason", "invalid_bearer")
			}
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.provider.Snapshot()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.provider.Snapshot()
	body := FormatPrometheusMetrics(snap)
	w.Header().Set("Content-Type", prometheusContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.reloadProvider == nil {
		if s.logger != nil {
			s.logger.Warn("admin ipc reload requested but no reload provider configured")
		}
		writeJSON(w, http.StatusNotImplemented, ReloadErrorResponse{
			Error: "config reload is not enabled on this instance",
		})
		return
	}

	reqCtx := r.Context()
	if _, hasDeadline := reqCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(reqCtx, defaultReloadTimeout)
		defer cancel()
	}

	summary, err := s.reloadProvider.Reload(reqCtx, "ipc")
	if err != nil {
		status := http.StatusInternalServerError
		var diags []config.Diagnostic
		var ce *config.ConfigError
		switch {
		case errors.Is(err, ErrReloadConflict) || errors.Is(err, contract.ErrClosed):
			status = http.StatusConflict
		case errors.As(err, &ce) || errors.Is(err, runtime.ErrReloadRejected):
			status = http.StatusUnprocessableEntity
			diags = config.ExtractDiagnostics(err)
		}
		if s.logger != nil {
			if status == http.StatusUnprocessableEntity {
				s.logger.Warn("admin ipc reload rejected", "status", status, "err", err)
			} else {
				s.logger.Error("admin ipc reload failed", "status", status, "err", err)
			}
		}
		writeJSON(w, status, ReloadErrorResponse{
			Error:       err.Error(),
			Diagnostics: diags,
		})
		return
	}

	resp := ReloadResponse{
		ReloadedAt: time.Now().UTC(),
		Summary:    summary,
	}
	if s.logger != nil {
		s.logger.Info("admin ipc reload succeeded",
			"generation", summary.Generation,
			"revoked_peers", len(summary.RevokedPeers),
			"log_level_changed", summary.LogLevelChanged)
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeInstanceFileAtomic(runDir, dstPath string, rec InstanceRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("adminipc: marshal instance record: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(runDir, ".instance-*.tmp")
	if err != nil {
		return fmt.Errorf("adminipc: create temp discovery file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("adminipc: chmod temp discovery file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("adminipc: write temp discovery file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("adminipc: close temp discovery file: %w", err)
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return fmt.Errorf("adminipc: rename discovery file: %w", err)
	}
	cleanup = false
	_ = os.Chmod(dstPath, 0o600)
	return nil
}
