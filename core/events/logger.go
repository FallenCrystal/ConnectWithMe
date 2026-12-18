package events

import (
	"fmt"
	"log/slog"
	"strings"

	"ConnectWithMe/core/model"
)

// ParseLevel parses "debug", "info", "warn", or "error" (case-insensitive).
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("events: invalid log level %q", s)
	}
}

// ParseLevelOrDefault parses s as a log level, returning fallback when s is invalid or empty.
func ParseLevelOrDefault(s string, fallback slog.Level) slog.Level {
	lvl, err := ParseLevel(s)
	if err != nil {
		return fallback
	}
	return lvl
}

// DynamicLevel wraps slog.LevelVar for lock-free runtime log level hot-reloading.
type DynamicLevel struct {
	lv slog.LevelVar
}

// NewDynamicLevel creates a DynamicLevel initialized to initial.
func NewDynamicLevel(initial slog.Level) *DynamicLevel {
	d := &DynamicLevel{}
	d.lv.Set(initial)
	return d
}

// Level implements slog.Leveler.
func (d *DynamicLevel) Level() slog.Level {
	if d == nil {
		return slog.LevelInfo
	}
	return d.lv.Level()
}

// Set updates the active log level atomically.
func (d *DynamicLevel) Set(l slog.Level) {
	if d == nil {
		return
	}
	d.lv.Set(l)
}

// SetString parses s and updates the active log level atomically on success.
// On error, the previous level remains unchanged.
func (d *DynamicLevel) SetString(s string) error {
	lvl, err := ParseLevel(s)
	if err != nil {
		return err
	}
	d.Set(lvl)
	return nil
}

// String returns the canonical string name of the current log level.
func (d *DynamicLevel) String() string {
	return d.Level().String()
}

// ComponentLogger returns a logger bound with component.
func ComponentLogger(base *slog.Logger, component string) *slog.Logger {
	if base == nil {
		base = slog.Default()
	}
	if component == "" {
		return base
	}
	return base.With(slog.String("component", component))
}

// WithComponent is an alias for ComponentLogger.
func WithComponent(base *slog.Logger, component string) *slog.Logger {
	return ComponentLogger(base, component)
}

// NetworkLogger returns a logger bound with network_id.
func NetworkLogger(base *slog.Logger, netID model.NetworkID) *slog.Logger {
	if base == nil {
		base = slog.Default()
	}
	return base.With(slog.String("network_id", string(netID)))
}

// PluginLogger returns a logger bound with network_id, plugin_type, and plugin_id.
func PluginLogger(base *slog.Logger, netID model.NetworkID, pluginType, pluginID string) *slog.Logger {
	if base == nil {
		base = slog.Default()
	}
	return base.With(
		slog.String("network_id", string(netID)),
		slog.String("plugin_type", pluginType),
		slog.String("plugin_id", pluginID),
	)
}

// WithPlugin appends only plugin_type and plugin_id to base, avoiding duplicate network_id attributes
// when deriving from an already network-bound logger.
func WithPlugin(base *slog.Logger, pluginType, pluginID string) *slog.Logger {
	if base == nil {
		base = slog.Default()
	}
	return base.With(
		slog.String("plugin_type", pluginType),
		slog.String("plugin_id", pluginID),
	)
}
