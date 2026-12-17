package tcpforward

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
)

const (
	TypeTCPExport = "service.tcp_export"
	TypeTCPImport = "service.tcp_import"

	defaultKindTCP     = "tcp.forward"
	defaultDialTimeout = 5 * time.Second

	resetCodeTargetUnreachable uint32 = 5
	resetCodeInternal          uint32 = 7
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      TypeTCPExport,
		Category:  contract.CategoryService,
		Summary:   "Export a local/reachable TCP endpoint as a logical CWM service",
		NewConfig: func() any { return defaultExportConfig() },
		NewPlugin: func() contract.Plugin { return NewExport() },
	})
	registry.Register(contract.PluginSpec{
		Type:      TypeTCPImport,
		Category:  contract.CategoryService,
		Summary:   "Listen on a local TCP port and forward connections to a CWM service",
		NewConfig: func() any { return defaultImportConfig() },
		NewPlugin: func() contract.Plugin { return NewImport() },
	})
}

// ExportConfig configures a service.tcp_export plugin instance (05 §8.1).
type ExportConfig struct {
	ServiceID   model.ServiceID `json:"service_id" jsonschema:"required,description=要发布的逻辑服务 ID"`
	Target      string          `json:"target" jsonschema:"required,description=转发目标 TCP host:port"`
	Kind        string          `json:"kind,omitempty" jsonschema:"default=tcp.forward,description=服务语义分类（默认 tcp.forward）"`
	DialTimeout schema.Duration `json:"dial_timeout,omitempty" jsonschema:"default=5s,description=连接转发目标 TCP 服务的超时时间"`
	Metadata    map[string]any  `json:"metadata,omitempty" jsonschema:"description=可选：服务目录附加业务元数据"`
}

func defaultExportConfig() *ExportConfig {
	return &ExportConfig{
		Kind:        defaultKindTCP,
		DialTimeout: schema.Duration(defaultDialTimeout),
	}
}

// Validate validates ExportConfig fields.
func (c *ExportConfig) Validate() error {
	if err := model.ValidateServiceID(c.ServiceID); err != nil {
		return fmt.Errorf("%s: %w", TypeTCPExport, err)
	}
	host, portStr, err := net.SplitHostPort(c.Target)
	if err != nil || host == "" {
		return fmt.Errorf("%s: invalid target %q", TypeTCPExport, c.Target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("%s: invalid target port in %q", TypeTCPExport, c.Target)
	}
	if c.DialTimeout < 0 {
		return fmt.Errorf("%s: dial_timeout must be non-negative", TypeTCPExport)
	}
	return nil
}

// ImportConfig configures a service.tcp_import plugin instance (05 §8.1).
type ImportConfig struct {
	ServiceID      model.ServiceID `json:"service_id" jsonschema:"required,description=要接入的逻辑服务 ID"`
	PreferredOwner model.NodeID    `json:"preferred_owner,omitempty" jsonschema:"description=可选：优先选择的服务提供方 NodeID"`
	Listen         string          `json:"listen" jsonschema:"required,description=本地监听地址，如 127.0.0.1:18080；端口为 0 时自动分配"`
	WaitForCatalog bool            `json:"wait_for_catalog,omitempty" jsonschema:"default=true,description=服务目录出现该服务后才开始监听"`
}

func defaultImportConfig() *ImportConfig {
	return &ImportConfig{
		WaitForCatalog: true,
	}
}

// Validate validates ImportConfig fields.
func (c *ImportConfig) Validate() error {
	if err := model.ValidateServiceID(c.ServiceID); err != nil {
		return fmt.Errorf("%s: %w", TypeTCPImport, err)
	}
	if c.PreferredOwner != "" {
		if err := model.ValidateNodeID(c.PreferredOwner); err != nil {
			return fmt.Errorf("%s: %w", TypeTCPImport, err)
		}
	}
	_, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("%s: invalid listen address %q: %w", TypeTCPImport, c.Listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s: invalid listen port in %q", TypeTCPImport, c.Listen)
	}
	return nil
}

var errHostNotBound = errors.New("service.tcpforward: NetworkHost is not bound")
