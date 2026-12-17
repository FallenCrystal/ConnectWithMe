package udpforward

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
	TypeUDPExport = "service.udp_export"
	TypeUDPImport = "service.udp_import"

	defaultKindUDP     = "udp.forward"
	defaultIdleTimeout = 60 * time.Second
	maxUDPPacketSize   = 65535

	resetCodeIdleTimeout       uint32 = 4
	resetCodeTargetUnreachable uint32 = 5
	resetCodeInternal          uint32 = 7
)

func init() {
	registry.Register(contract.PluginSpec{
		Type:      TypeUDPExport,
		Category:  contract.CategoryService,
		Summary:   "Export a local/reachable UDP endpoint as a logical CWM service",
		NewConfig: func() any { return defaultExportConfig() },
		NewPlugin: func() contract.Plugin { return NewExport() },
	})
	registry.Register(contract.PluginSpec{
		Type:      TypeUDPImport,
		Category:  contract.CategoryService,
		Summary:   "Listen on a local UDP port and forward datagrams to a CWM service",
		NewConfig: func() any { return defaultImportConfig() },
		NewPlugin: func() contract.Plugin { return NewImport() },
	})
}

// UDPExportConfig configures a service.udp_export plugin instance (05 §8.2).
type UDPExportConfig struct {
	ServiceID   model.ServiceID `json:"service_id" jsonschema:"required,description=要发布的逻辑服务 ID"`
	Target      string          `json:"target" jsonschema:"required,description=转发目标 UDP host:port"`
	Kind        string          `json:"kind,omitempty" jsonschema:"default=udp.forward,description=服务语义分类（默认 udp.forward）"`
	IdleTimeout schema.Duration `json:"idle_timeout,omitempty" jsonschema:"default=60s,description=通道空闲回收超时时间"`
	Metadata    map[string]any  `json:"metadata,omitempty" jsonschema:"description=可选：服务目录附加业务元数据"`
}

func defaultExportConfig() *UDPExportConfig {
	return &UDPExportConfig{
		Kind:        defaultKindUDP,
		IdleTimeout: schema.Duration(defaultIdleTimeout),
	}
}

// Validate validates UDPExportConfig fields.
func (c *UDPExportConfig) Validate() error {
	if err := model.ValidateServiceID(c.ServiceID); err != nil {
		return fmt.Errorf("%s: %w", TypeUDPExport, err)
	}
	host, portStr, err := net.SplitHostPort(c.Target)
	if err != nil || host == "" {
		return fmt.Errorf("%s: invalid target %q", TypeUDPExport, c.Target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("%s: invalid target port in %q", TypeUDPExport, c.Target)
	}
	if c.IdleTimeout < 0 {
		return fmt.Errorf("%s: idle_timeout must be non-negative", TypeUDPExport)
	}
	return nil
}

// UDPImportConfig configures a service.udp_import plugin instance (05 §8.2).
type UDPImportConfig struct {
	ServiceID      model.ServiceID `json:"service_id" jsonschema:"required,description=要接入的逻辑服务 ID"`
	PreferredOwner model.NodeID    `json:"preferred_owner,omitempty" jsonschema:"description=可选：优先选择的服务提供方 NodeID"`
	Listen         string          `json:"listen" jsonschema:"required,description=本地 UDP 监听地址，如 127.0.0.1:19132；端口为 0 时自动分配"`
	IdleTimeout    schema.Duration `json:"idle_timeout,omitempty" jsonschema:"default=60s,description=客户端通道映射空闲回收超时时间"`
	WaitForCatalog bool            `json:"wait_for_catalog,omitempty" jsonschema:"default=true,description=服务目录出现该服务后才开始监听"`
}

func defaultImportConfig() *UDPImportConfig {
	return &UDPImportConfig{
		IdleTimeout:    schema.Duration(defaultIdleTimeout),
		WaitForCatalog: true,
	}
}

// Validate validates UDPImportConfig fields.
func (c *UDPImportConfig) Validate() error {
	if err := model.ValidateServiceID(c.ServiceID); err != nil {
		return fmt.Errorf("%s: %w", TypeUDPImport, err)
	}
	if c.PreferredOwner != "" {
		if err := model.ValidateNodeID(c.PreferredOwner); err != nil {
			return fmt.Errorf("%s: %w", TypeUDPImport, err)
		}
	}
	_, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("%s: invalid listen address %q: %w", TypeUDPImport, c.Listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s: invalid listen port in %q", TypeUDPImport, c.Listen)
	}
	if c.IdleTimeout < 0 {
		return fmt.Errorf("%s: idle_timeout must be non-negative", TypeUDPImport)
	}
	return nil
}

var errHostNotBound = errors.New("service.udpforward: NetworkHost is not bound")
