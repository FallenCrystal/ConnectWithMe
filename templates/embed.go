package templates

import (
	"embed"
	"fmt"
	"strings"
)

// FS embeds all builtin JSONC templates and starter profiles.
//
//go:embed *.template.jsonc starters/*.profile.jsonc
var FS embed.FS

// BuiltinTemplateInfo describes a builtin configuration template.
type BuiltinTemplateInfo struct {
	Name        string `json:"name"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	StarterFile string `json:"starter_file"`
}

var builtinTemplates = []BuiltinTemplateInfo{
	{
		Name:        "client-basic",
		Summary:     "Standard client connecting to an anchor host via TCP bootstrap + UDP/relay discovery + TCP service import",
		Description: "标准客户端模板：通过 TCP 引导候选连接房主，启用共享 UDP 套接字、对端反射与锚点中继发现，并在本地监听暴露远程 TCP 服务。",
		StarterFile: "starters/client-basic.profile.jsonc",
	},
	{
		Name:        "host-basic",
		Summary:     "Standard anchor host listening on TCP & UDP with static/reflexive/relay discovery and TCP service export",
		Description: "标准房主模板：同时监听 TCP 与共享 UDP 入站，发布静态公网候选、反射与中继服务，并将本地 TCP 服务发布到组网。",
		StarterFile: "starters/host-basic.profile.jsonc",
	},
	{
		Name:        "host-forwarded",
		Summary:     "Anchor host behind a local port-forwarder or reverse proxy using IP ACL + PROXY protocol",
		Description: "端口转发/反向代理后房主模板：仅监听本地回环地址，通过 ip_acl 与 proxy_protocol 核验上游真实来源并发布服务。",
		StarterFile: "starters/host-forwarded.profile.jsonc",
	},
	{
		Name:        "client-socks5",
		Summary:     "Client dialing out through a SOCKS5 proxy with relay fallback and TCP service import",
		Description: "SOCKS5 代理出站客户端模板：通过 outbound.socks5 经代理连接房主，并支持经锚点中继与本地 TCP 服务接入。",
		StarterFile: "starters/client-socks5.profile.jsonc",
	},
}

// ListBuiltinTemplates returns metadata for all builtin templates in deterministic order.
func ListBuiltinTemplates() []BuiltinTemplateInfo {
	out := make([]BuiltinTemplateInfo, len(builtinTemplates))
	copy(out, builtinTemplates)
	return out
}

// StarterProfile returns the starter profile JSONC bytes for the named builtin template
// (accepting either "<name>" or "builtin:<name>").
func StarterProfile(name string) ([]byte, error) {
	clean := strings.TrimPrefix(name, "builtin:")
	for _, info := range builtinTemplates {
		if info.Name == clean {
			return FS.ReadFile(info.StarterFile)
		}
	}
	return nil, fmt.Errorf("templates: unknown builtin template %q", name)
}
