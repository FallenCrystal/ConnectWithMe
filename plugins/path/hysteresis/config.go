package hysteresis

import (
	"errors"
	"fmt"
	"math"
	"time"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/schema"
)

const (
	// PluginType is the registry plugin type identifier for path.quality_hysteresis.
	PluginType = "path.quality_hysteresis"

	defaultMinProbeSamples           = 5
	defaultSwitchScoreRatio          = 0.80
	defaultMinScoreDeltaMs           = 10.0
	defaultHoldDownDuration          = 5 * time.Second
	defaultKeepStandbyLinks          = 2
	defaultReliableDatagramPenaltyMs = 30.0
)

var _ contract.Validator = (*Config)(nil)

// Config configures path.quality_hysteresis (05 §0.1, §6.2).
type Config struct {
	MinProbeSamples           int             `json:"min_probe_samples,omitempty" jsonschema:"default=5,minimum=1,description=链路从 WarmingUp 转为 Active 及参与健康切换或裁剪所需的最少探测样本数"`
	SwitchScoreRatio          float64         `json:"switch_score_ratio,omitempty" jsonschema:"default=0.80,minimum=0.1,maximum=0.99,description=健康状态下切换到更优主链路所需满足的最大得分比值（cand <= cur * ratio）"`
	MinScoreDeltaMs           float64         `json:"min_score_delta_ms,omitempty" jsonschema:"default=10,minimum=0,description=健康状态下切换到更优主链路所需满足的最小得分差值（cur - cand >= delta）"`
	HoldDownDuration          schema.Duration `json:"hold_down_duration,omitempty" jsonschema:"default=5s,description=两次主动切换主链路之间的最小冷却时间间隔"`
	KeepStandbyLinks          int             `json:"keep_standby_links,omitempty" jsonschema:"default=2,minimum=0,description=除主链路外保留的热备 Active 链路数量"`
	ReliableDatagramPenaltyMs float64         `json:"reliable_datagram_penalty_ms,omitempty" jsonschema:"default=30,minimum=0,description=计算 DatagramPrimary 时对可靠有序链路施加的额外代价惩罚（毫秒）"`
}

// NewConfig returns a Config populated with authoritative 05 §0.1 defaults.
func NewConfig() *Config {
	return &Config{
		MinProbeSamples:           defaultMinProbeSamples,
		SwitchScoreRatio:          defaultSwitchScoreRatio,
		MinScoreDeltaMs:           defaultMinScoreDeltaMs,
		HoldDownDuration:          schema.Duration(defaultHoldDownDuration),
		KeepStandbyLinks:          defaultKeepStandbyLinks,
		ReliableDatagramPenaltyMs: defaultReliableDatagramPenaltyMs,
	}
}

// Validate validates Config constraints per 05 §0.1.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("path.quality_hysteresis: nil config")
	}
	if c.MinProbeSamples < 1 {
		return fmt.Errorf("path.quality_hysteresis: min_probe_samples must be >= 1, got %d", c.MinProbeSamples)
	}
	if math.IsNaN(c.SwitchScoreRatio) || math.IsInf(c.SwitchScoreRatio, 0) || c.SwitchScoreRatio < 0.1 || c.SwitchScoreRatio > 0.99 {
		return fmt.Errorf("path.quality_hysteresis: switch_score_ratio must be in [0.1, 0.99], got %v", c.SwitchScoreRatio)
	}
	if math.IsNaN(c.MinScoreDeltaMs) || math.IsInf(c.MinScoreDeltaMs, 0) || c.MinScoreDeltaMs < 0 {
		return fmt.Errorf("path.quality_hysteresis: min_score_delta_ms must be finite and >= 0, got %v", c.MinScoreDeltaMs)
	}
	if c.HoldDownDuration < 0 {
		return fmt.Errorf("path.quality_hysteresis: hold_down_duration must be >= 0, got %s", c.HoldDownDuration)
	}
	if c.KeepStandbyLinks < 0 {
		return fmt.Errorf("path.quality_hysteresis: keep_standby_links must be >= 0, got %d", c.KeepStandbyLinks)
	}
	if math.IsNaN(c.ReliableDatagramPenaltyMs) || math.IsInf(c.ReliableDatagramPenaltyMs, 0) || c.ReliableDatagramPenaltyMs < 0 {
		return fmt.Errorf("path.quality_hysteresis: reliable_datagram_penalty_ms must be finite and >= 0, got %v", c.ReliableDatagramPenaltyMs)
	}
	return nil
}
