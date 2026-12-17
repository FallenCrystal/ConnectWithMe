package passthrough

import (
	"context"
	"errors"
	"fmt"

	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
)

const PluginType = "codec.passthrough"

func init() {
	registry.Register(contract.PluginSpec{
		Type:      PluginType,
		Category:  contract.CategoryCodec,
		Summary:   "Pass-through codec that returns the inner channel unmodified",
		NewConfig: func() any { return &contract.EmptyConfig{} },
		NewPlugin: func() contract.Plugin { return New() },
	})
}

var (
	_ contract.ProtocolCodecPlugin = (*Plugin)(nil)
	_ contract.Provisioner         = (*Plugin)(nil)
)

// Plugin implements codec.passthrough (05 §7.1).
type Plugin struct{}

// New creates a new codec.passthrough plugin instance.
func New() *Plugin {
	return &Plugin{}
}

// Type returns PluginType.
func (p *Plugin) Type() string {
	return PluginType
}

// Provision validates the empty configuration.
func (p *Plugin) Provision(_ contract.ProvisionContext, cfg any) error {
	switch cfg.(type) {
	case nil, *contract.EmptyConfig, contract.EmptyConfig:
		return nil
	default:
		return fmt.Errorf("codec.passthrough: unexpected config type %T", cfg)
	}
}

// Descriptor returns the codec protocol descriptor.
func (p *Plugin) Descriptor() contract.CodecDescriptor {
	return contract.CodecDescriptor{
		ExternalProto:    model.ProtoRawBytes,
		InternalProto:    model.ProtoRawBytes,
		RequiredDelivery: model.DeliveryReliableOrdered,
	}
}

// WrapChannel returns inner directly without modification.
func (p *Plugin) WrapChannel(_ context.Context, inner contract.Channel, _ contract.CodecSide) (contract.Channel, error) {
	if inner == nil {
		return nil, errors.New("codec.passthrough: nil inner channel")
	}
	return inner, nil
}
