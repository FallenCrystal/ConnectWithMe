package events

import (
	"log/slog"

	"ConnectWithMe/core/model"
)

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
