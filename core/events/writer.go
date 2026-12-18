package events

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	// DefaultLogMaxSize is the default maximum size of a log file before rotation (10 MiB, 05 §0.1).
	DefaultLogMaxSize int64 = 10 * 1024 * 1024
	// DefaultLogMaxFiles is the default maximum number of log files retained including the active file (05 §0.1).
	DefaultLogMaxFiles int = 5
)

// RotatingFileWriter provides pure-Go, thread-safe size-based log file rotation
// with bounded history files (<path>, <path>.1 .. <path>.<maxFiles-1>).
type RotatingFileWriter struct {
	mu       sync.Mutex
	path     string
	maxSize  int64
	maxFiles int
	file     *os.File
	size     int64
}

// NewRotatingFileWriter opens path for appending and rotates when writes exceed maxSize bytes.
// Non-positive maxSize or maxFiles values fall back to DefaultLogMaxSize and DefaultLogMaxFiles.
func NewRotatingFileWriter(path string, maxSize int64, maxFiles int) (*RotatingFileWriter, error) {
	if path == "" {
		return nil, errors.New("events: rotating file path must not be empty")
	}
	if maxSize <= 0 {
		maxSize = DefaultLogMaxSize
	}
	if maxFiles <= 0 {
		maxFiles = DefaultLogMaxFiles
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("events: create log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("events: open log file %q: %w", path, err)
	}
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	return &RotatingFileWriter{
		path:     path,
		maxSize:  maxSize,
		maxFiles: maxFiles,
		file:     f,
		size:     size,
	}, nil
}

// Write appends p to the active log file, rotating first when the write would exceed maxSize.
func (w *RotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.maxSize > 0 && w.size > 0 && w.size+int64(len(p)) > w.maxSize {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *RotatingFileWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}

	if w.maxFiles <= 1 {
		_ = os.Remove(w.path)
	} else {
		oldest := fmt.Sprintf("%s.%d", w.path, w.maxFiles-1)
		_ = os.Remove(oldest)
		for i := w.maxFiles - 2; i >= 1; i-- {
			src := fmt.Sprintf("%s.%d", w.path, i)
			dst := fmt.Sprintf("%s.%d", w.path, i+1)
			if _, err := os.Stat(src); err == nil {
				_ = os.Remove(dst)
				_ = os.Rename(src, dst)
			}
		}
		dst1 := fmt.Sprintf("%s.1", w.path)
		if _, err := os.Stat(w.path); err == nil {
			_ = os.Remove(dst1)
			_ = os.Rename(w.path, dst1)
		}
	}

	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("events: reopen rotated log file %q: %w", w.path, err)
	}
	w.file = f
	w.size = 0
	return nil
}

// Sync flushes the active file descriptor to stable storage.
func (w *RotatingFileWriter) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return os.ErrClosed
	}
	return w.file.Sync()
}

// Close closes the underlying file handle. Calling Close multiple times is safe and idempotent.
func (w *RotatingFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
