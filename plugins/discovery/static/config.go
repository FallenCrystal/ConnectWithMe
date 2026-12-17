package static

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"github.com/invopop/jsonschema"
)

var candidateIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

// StaticCandidate describes a statically configured candidate entry for discovery.static.
type StaticCandidate struct {
	ID          string               `json:"id,omitempty" jsonschema:"pattern=^[a-zA-Z0-9._-]{1\\,64}$,description=可选：候选 ID，省略时按内容自动生成"`
	HandlerType string               `json:"handler_type" jsonschema:"required,minLength=1,description=候选连接器 HandlerType，如 transport.tcp"`
	Priority    int                  `json:"priority,omitempty" jsonschema:"description=候选优先级，数值越大越优先"`
	IsRelay     bool                 `json:"is_relay,omitempty" jsonschema:"description=是否为中继候选"`
	CostWeight  int                  `json:"cost_weight,omitempty" jsonschema:"minimum=0,description=链路代价权重（0 表示使用默认 100）"`
	Tags        []string             `json:"tags,omitempty" jsonschema:"description=候选标签，用于本地 dial_profiles 匹配"`
	Spec        json.RawMessage      `json:"spec" jsonschema:"required,description=远端连接参数对象"`
	Scope       model.CandidateScope `json:"scope,omitempty" jsonschema:"enum=network,enum=host_only,enum=direct_peers,default=network,description=候选发布范围（默认 network）"`
	TTLMs       int64                `json:"ttl_ms,omitempty" jsonschema:"minimum=0,description=候选有效毫秒数（0 表示随会话存活）"`
}

// JSONSchemaExtend ensures Spec exports as a JSON object in Draft 2020-12 Schema.
func (StaticCandidate) JSONSchemaExtend(s *jsonschema.Schema) {
	if s.Properties == nil {
		return
	}
	if p, ok := s.Properties.Get("spec"); ok && p != nil {
		p.Type = "object"
	}
}

// Config configures discovery.static.
type Config struct {
	Candidates []StaticCandidate `json:"candidates" jsonschema:"required,description=启动时发布的静态候选列表"`
}

// Validate performs semantic validation on Config.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("discovery.static: nil config")
	}
	seenIDs := make(map[string]int, len(c.Candidates))
	for i, cand := range c.Candidates {
		if cand.ID != "" {
			if !candidateIDRe.MatchString(cand.ID) {
				return fmt.Errorf("discovery.static: candidates[%d].id %q must match ^[a-zA-Z0-9._-]{1,64}$", i, cand.ID)
			}
			if prev, dup := seenIDs[cand.ID]; dup {
				return fmt.Errorf("discovery.static: duplicate candidate id %q at candidates[%d] and candidates[%d]", cand.ID, prev, i)
			}
			seenIDs[cand.ID] = i
		}
		if cand.HandlerType == "" {
			return fmt.Errorf("discovery.static: candidates[%d].handler_type is required", i)
		}
		if cand.CostWeight < 0 {
			return fmt.Errorf("discovery.static: candidates[%d].cost_weight must be >= 0, got %d", i, cand.CostWeight)
		}
		if cand.TTLMs < 0 {
			return fmt.Errorf("discovery.static: candidates[%d].ttl_ms must be >= 0, got %d", i, cand.TTLMs)
		}
		switch cand.Scope {
		case "", model.ScopeNetwork, model.ScopeHostOnly, model.ScopeDirectPeers:
		default:
			return fmt.Errorf("discovery.static: candidates[%d].scope %q must be one of network, host_only, direct_peers", i, cand.Scope)
		}
		trimmed := bytes.TrimSpace(cand.Spec)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return fmt.Errorf("discovery.static: candidates[%d].spec is required and must be a JSON object", i)
		}
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
			return fmt.Errorf("discovery.static: candidates[%d].spec must be a JSON object", i)
		}
	}
	return nil
}

// CandidateSpecs implements contract.CandidateSpecProvider for Stage 7 validation.
func (c *Config) CandidateSpecs() []contract.CandidateSpecEntry {
	if c == nil || len(c.Candidates) == 0 {
		return nil
	}
	out := make([]contract.CandidateSpecEntry, len(c.Candidates))
	for i, cand := range c.Candidates {
		out[i] = contract.CandidateSpecEntry{
			HandlerType: cand.HandlerType,
			Spec:        cand.Spec,
		}
	}
	return out
}
