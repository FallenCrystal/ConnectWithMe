package runtime

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"ConnectWithMe/core/events"
)

const (
	defaultWatchInterval = 2 * time.Second
	defaultWatchDebounce = 500 * time.Millisecond
)

type fileFingerprint struct {
	exists bool
	size   int64
	mtime  int64
	sha256 [32]byte
}

// ConfigWatcher polls a set of local configuration/asset files via SHA-256 content hashing
// and invokes onChange after a stable debounce window (07 §2.2, §5.2).
// Pure Go, zero external dependencies, immune to atomic rename / inode swaps across platforms.
type ConfigWatcher struct {
	mu       sync.Mutex
	files    []string
	interval time.Duration
	debounce time.Duration
	logger   *slog.Logger
	onChange func()

	baseline map[string]fileFingerprint

	running  bool
	cancel   context.CancelFunc
	doneCh   chan struct{}
	updateCh chan struct{}
}

// NewConfigWatcher constructs a pure-Go SHA-256 polling watcher with debounce.
func NewConfigWatcher(files []string, interval, debounce time.Duration, logger *slog.Logger, onChange func()) *ConfigWatcher {
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	if debounce <= 0 {
		debounce = defaultWatchDebounce
	}
	cleanFiles := normalizeWatchFiles(files)
	var watchLogger *slog.Logger
	if logger != nil {
		watchLogger = events.ComponentLogger(logger, "watcher")
	}
	return &ConfigWatcher{
		files:    cleanFiles,
		interval: interval,
		debounce: debounce,
		logger:   watchLogger,
		onChange: onChange,
		baseline: snapshotFiles(cleanFiles),
		updateCh: make(chan struct{}, 1),
	}
}

// Update atomically updates the watched file list, polling interval, and debounce duration,
// refreshing the baseline snapshot for the updated file set.
func (w *ConfigWatcher) Update(files []string, interval, debounce time.Duration) {
	if interval <= 0 {
		interval = defaultWatchInterval
	}
	if debounce <= 0 {
		debounce = defaultWatchDebounce
	}
	cleanFiles := normalizeWatchFiles(files)
	newBaseline := snapshotFiles(cleanFiles)

	w.mu.Lock()
	w.files = cleanFiles
	w.interval = interval
	w.debounce = debounce
	w.baseline = newBaseline
	logger := w.logger
	w.mu.Unlock()

	if logger != nil {
		logger.Debug("config watcher updated",
			"files", len(cleanFiles),
			"interval_ms", interval.Milliseconds(),
			"debounce_ms", debounce.Milliseconds())
	}

	select {
	case w.updateCh <- struct{}{}:
	default:
	}
}

// Start begins background polling without blocking.
func (w *ConfigWatcher) Start(ctx context.Context) {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	w.cancel = cancel
	w.doneCh = done
	w.running = true
	w.baseline = snapshotFiles(w.files)
	filesCount := len(w.files)
	interval := w.interval
	debounce := w.debounce
	logger := w.logger
	w.mu.Unlock()

	if logger != nil {
		logger.Info("config watcher started",
			"files", filesCount,
			"interval_ms", interval.Milliseconds(),
			"debounce_ms", debounce.Milliseconds())
	}

	go w.loop(runCtx, done)
}

// Stop stops background polling idempotently and waits for the goroutine to exit.
func (w *ConfigWatcher) Stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	w.running = false
	cancel := w.cancel
	done := w.doneCh
	w.cancel = nil
	w.doneCh = nil
	logger := w.logger
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	if logger != nil {
		logger.Info("config watcher stopped")
	}
}

func (w *ConfigWatcher) loop(ctx context.Context, done chan struct{}) {
	defer close(done)

	w.mu.Lock()
	curInterval := w.interval
	w.mu.Unlock()

	ticker := time.NewTicker(curInterval)
	defer ticker.Stop()

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	var pending map[string]fileFingerprint
	debounceActive := false

	stopDebounce := func() {
		if debounceTimer != nil {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
		}
		debounceCh = nil
		debounceActive = false
		pending = nil
	}

	armDebounce := func(d time.Duration, snap map[string]fileFingerprint) {
		pending = snap
		debounceActive = true
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(d)
		} else {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer.Reset(d)
		}
		debounceCh = debounceTimer.C
	}

	defer stopDebounce()

	for {
		select {
		case <-ctx.Done():
			return

		case <-w.updateCh:
			w.mu.Lock()
			newInterval := w.interval
			w.mu.Unlock()
			if newInterval != curInterval {
				curInterval = newInterval
				ticker.Reset(curInterval)
			}
			stopDebounce()

		case <-ticker.C:
			w.mu.Lock()
			files := slices.Clone(w.files)
			baseline := w.baseline
			debounce := w.debounce
			logger := w.logger
			w.mu.Unlock()

			cur := snapshotFiles(files)
			if !debounceActive {
				if !sameContentSnapshot(cur, baseline) {
					if logger != nil {
						logger.Debug("config file modification detected; starting debounce",
							"debounce_ms", debounce.Milliseconds())
					}
					armDebounce(debounce, cur)
				}
			} else {
				if !sameContentSnapshot(cur, pending) {
					if logger != nil {
						logger.Debug("config file modified during debounce; resetting timer",
							"debounce_ms", debounce.Milliseconds())
					}
					armDebounce(debounce, cur)
				}
			}

		case <-debounceCh:
			w.mu.Lock()
			files := slices.Clone(w.files)
			baseline := w.baseline
			debounce := w.debounce
			logger := w.logger
			onChange := w.onChange
			w.mu.Unlock()

			cur := snapshotFiles(files)
			if !sameContentSnapshot(cur, pending) {
				armDebounce(debounce, cur)
				continue
			}
			stopDebounce()
			if sameContentSnapshot(cur, baseline) {
				if logger != nil {
					logger.Debug("config file reverted before debounce elapsed; skipping reload")
				}
				continue
			}

			w.mu.Lock()
			w.baseline = cur
			w.mu.Unlock()

			if logger != nil {
				logger.Info("config file change stabilized; triggering reload")
			}
			if onChange != nil {
				onChange()
			}
		}
	}
}

func normalizeWatchFiles(files []string) []string {
	if len(files) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(files))
	out := make([]string, 0, len(files))
	for _, f := range files {
		if f == "" {
			continue
		}
		clean := filepath.Clean(f)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out
}

func snapshotFiles(files []string) map[string]fileFingerprint {
	snap := make(map[string]fileFingerprint, len(files))
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil || !info.Mode().IsRegular() {
			snap[f] = fileFingerprint{exists: false}
			continue
		}
		file, err := os.Open(f)
		if err != nil {
			snap[f] = fileFingerprint{exists: false}
			continue
		}
		fInfo, statErr := file.Stat()
		if statErr != nil || !fInfo.Mode().IsRegular() {
			_ = file.Close()
			snap[f] = fileFingerprint{exists: false}
			continue
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, file)
		_ = file.Close()
		if copyErr != nil {
			snap[f] = fileFingerprint{exists: false}
			continue
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		snap[f] = fileFingerprint{
			exists: true,
			size:   n,
			mtime:  fInfo.ModTime().UnixNano(),
			sha256: sum,
		}
	}
	return snap
}

func sameContentSnapshot(a, b map[string]fileFingerprint) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok {
			return false
		}
		if va.exists != vb.exists || va.size != vb.size || va.sha256 != vb.sha256 {
			return false
		}
	}
	return true
}
