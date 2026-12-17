package passthrough

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

type stubChannel struct {
	id   model.ChannelID
	spec contract.ChannelOpenSpec
	peer model.PeerIdentity
}

func (s *stubChannel) ID() model.ChannelID                    { return s.id }
func (s *stubChannel) Spec() contract.ChannelOpenSpec         { return s.spec }
func (s *stubChannel) Peer() model.PeerIdentity             { return s.peer }
func (s *stubChannel) SendEnvelope(context.Context, contract.Envelope) error { return nil }
func (s *stubChannel) RecvEnvelope(context.Context) (contract.Envelope, error) {
	return contract.Envelope{}, nil
}
func (s *stubChannel) AsStream() (contract.HalfClosableStream, error) {
	return nil, contract.ErrStreamNotSupported
}
func (s *stubChannel) Reset(uint32) error { return nil }
func (s *stubChannel) Close() error       { return nil }

func TestPassthroughRegistrationAndDescriptor(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("%s not registered in default registry", PluginType)
	}
	if spec.Category != contract.CategoryCodec {
		t.Fatalf("expected CategoryCodec, got %q", spec.Category)
	}
	if spec.SlotDefault {
		t.Fatalf("codec.passthrough must not set SlotDefault")
	}

	p := New()
	if p.Type() != PluginType {
		t.Fatalf("unexpected Type(): %q", p.Type())
	}
	if err := p.Provision(contract.ProvisionContext{}, &contract.EmptyConfig{}); err != nil {
		t.Fatalf("Provision(&EmptyConfig{}): %v", err)
	}
	if err := p.Provision(contract.ProvisionContext{}, nil); err != nil {
		t.Fatalf("Provision(nil): %v", err)
	}
	if err := p.Provision(contract.ProvisionContext{}, "invalid"); err == nil {
		t.Fatalf("expected error for invalid config type")
	}

	desc := p.Descriptor()
	if desc.ExternalProto != model.ProtoRawBytes || desc.InternalProto != model.ProtoRawBytes || desc.RequiredDelivery != model.DeliveryReliableOrdered {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}
}

func TestPassthroughWrapChannel(t *testing.T) {
	p := New()
	if _, err := p.WrapChannel(context.Background(), nil, contract.CodecSideConsumer); err == nil {
		t.Fatalf("expected error on nil inner channel")
	}

	inner := &stubChannel{
		id: 1,
		spec: contract.ChannelOpenSpec{
			ServiceID:    "svc",
			Delivery:     model.DeliveryReliableOrdered,
			PayloadProto: model.ProtoRawBytes,
		},
	}

	for _, side := range []contract.CodecSide{contract.CodecSideConsumer, contract.CodecSideProvider} {
		wrapped, err := p.WrapChannel(context.Background(), inner, side)
		if err != nil {
			t.Fatalf("WrapChannel(%d): %v", side, err)
		}
		if wrapped != inner {
			t.Fatalf("WrapChannel(%d) did not return inner unchanged", side)
		}
	}
}

func TestPassthroughSchemaValidation(t *testing.T) {
	spec, ok := registry.Default().Lookup(PluginType)
	if !ok {
		t.Fatalf("%s not registered", PluginType)
	}
	bundle, err := schema.GenerateSchemas(&config.RootConfig{}, []schema.PluginSchemaInput{
		{
			Type:         spec.Type,
			Category:     string(spec.Category),
			Summary:      spec.Summary,
			ConfigSample: spec.NewConfig(),
		},
	})
	if err != nil {
		t.Fatalf("GenerateSchemas: %v", err)
	}
	compiled, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("CompileAndValidateDraft202012: %v", err)
	}

	validDoc := map[string]any{
		"schema_version": "cwm.config/v1",
		"kind":           "profile",
		"networks": []any{
			map[string]any{
				"id":   "net1",
				"auth": map[string]any{"type": "auth.mock", "config": map[string]any{}},
				"services": []any{
					map[string]any{
						"id":      "svc1",
						"service": map[string]any{"type": "service.mock", "config": map[string]any{}},
						"codecs": []any{
							map[string]any{
								"type":   PluginType,
								"config": map[string]any{},
							},
						},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(validDoc)
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if err := compiled.Validate(inst); err != nil {
		t.Fatalf("valid passthrough config failed schema validation: %v", err)
	}

	// EmptyConfig has additionalProperties=false, so unknown config fields must fail.
	validDoc["networks"].([]any)[0].(map[string]any)["services"].([]any)[0].(map[string]any)["codecs"].([]any)[0].(map[string]any)["config"] = map[string]any{"unexpected": true}
	rawBad, _ := json.Marshal(validDoc)
	instBad, _ := jv6.UnmarshalJSON(bytes.NewReader(rawBad))
	if err := compiled.Validate(instBad); err == nil {
		t.Fatalf("expected unknown config field to fail Draft 2020-12 validation")
	}
}
