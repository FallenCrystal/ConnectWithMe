package loopback_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/contract"
	"ConnectWithMe/core/model"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/core/schema"
	"ConnectWithMe/plugins/transport/loopback"
	jv6 "github.com/santhosh-tekuri/jsonschema/v6"
)

type engineAttachments struct {
	mu   sync.Mutex
	data map[string]any
}

func (e *engineAttachments) get(key string, create func() any) any {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.data == nil {
		e.data = make(map[string]any)
	}
	if v, ok := e.data[key]; ok {
		return v
	}
	v := create()
	e.data[key] = v
	return v
}

type mockHost struct {
	contract.NetworkHost
	shared *engineAttachments
}

func (m *mockHost) EngineAttachment(key string, create func() any) any {
	return m.shared.get(key, create)
}

func TestLoopbackRegistrationAndTransfer(t *testing.T) {
	spec, ok := registry.Default().Lookup(loopback.PluginType)
	if !ok {
		t.Fatalf("%s not registered", loopback.PluginType)
	}
	if spec.LinkKinds != contract.LinkKindPacket {
		t.Fatalf("expected LinkKindPacket, got %d", spec.LinkKinds)
	}
	if spec.RequiredOutboundCaps != (contract.OutboundCaps{}) {
		t.Fatalf("expected zero RequiredOutboundCaps, got %+v", spec.RequiredOutboundCaps)
	}
	if len(spec.Connectors) != 1 || spec.Connectors[0].HandlerType != loopback.PluginType {
		t.Fatalf("unexpected connectors: %+v", spec.Connectors)
	}
	capProv, ok := spec.NewConfig().(contract.ReliableFrameCapacityProvider)
	if !ok {
		t.Fatal("ListenerConfig must implement ReliableFrameCapacityProvider")
	}
	if maxB, ok := capProv.MaxReliableFrameBytes(); !ok || maxB != 65535 {
		t.Fatalf("MaxReliableFrameBytes = (%d, %v), want (65535, true)", maxB, ok)
	}

	shared := &engineAttachments{}
	hostServer := &mockHost{shared: shared}
	hostClient := &mockHost{shared: shared}

	srv := spec.NewPlugin().(*loopback.Plugin)
	if err := srv.Provision(contract.ProvisionContext{InstanceID: "lb-in"}, &loopback.ListenerConfig{
		ChannelName: "main",
		QueueDepth:  32,
	}); err != nil {
		t.Fatal(err)
	}
	srv.BindNetworkHost(hostServer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inCh := make(chan contract.RawLink, 1)
	if err := srv.Listen(ctx, func(_ context.Context, link contract.RawLink) {
		inCh <- link
	}); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Connector instance skips Provision per 03 §4.2
	cli := spec.NewPlugin().(*loopback.Plugin)
	cli.BindNetworkHost(hostClient)
	conn, ok := cli.Connector(loopback.PluginType)
	if !ok {
		t.Fatal("Connector not found")
	}

	outLink, err := conn.Connect(ctx, "n_target", &loopback.DialSpec{ChannelName: "main"}, &loopback.LocalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer outLink.Close()

	var inLink contract.RawLink
	select {
	case inLink = <-inCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for inbound loopback link")
	}
	defer inLink.Close()

	if outLink.Meta().Local().Kind != model.EndpointKindLoopback || outLink.Meta().Local().Value != "inproc://main" {
		t.Fatalf("unexpected Local endpoint: %+v", outLink.Meta().Local())
	}
	if outLink.Meta().Capabilities().NativeReliability != model.ReliabilityOrderedStream {
		t.Fatalf("unexpected reliability: %v", outLink.Meta().Capabilities().NativeReliability)
	}

	// Send outbound -> inbound
	f1 := model.AcquireBuffer(5)
	copy(f1.Bytes(), "hello")
	if err := outLink.Packet().SendFrame(ctx, f1); err != nil {
		t.Fatal(err)
	}
	got1, err := inLink.Packet().RecvFrame(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(got1.Bytes()) != "hello" {
		t.Fatalf("got %q, want hello", got1.Bytes())
	}
	got1.Release()

	// Send inbound -> outbound
	f2 := model.AcquireBuffer(5)
	copy(f2.Bytes(), "world")
	if err := inLink.Packet().SendFrame(ctx, f2); err != nil {
		t.Fatal(err)
	}
	got2, err := outLink.Packet().RecvFrame(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(got2.Bytes()) != "world" {
		t.Fatalf("got %q, want world", got2.Bytes())
	}
	got2.Release()

	// Oversized frame returns ErrFrameTooLarge
	big := model.AcquireBuffer(65536)
	if err := outLink.Packet().SendFrame(ctx, big); err != contract.ErrFrameTooLarge {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

type schemaMockPlugin struct{ typ string }

func (p schemaMockPlugin) Type() string { return p.typ }

func TestLoopback_Draft202012SchemaValidation(t *testing.T) {
	spec, ok := registry.Default().Lookup(loopback.PluginType)
	if !ok {
		t.Fatalf("%s not registered", loopback.PluginType)
	}
	reg := registry.New()
	reg.Register(spec)
	reg.Register(contract.PluginSpec{
		Type:      "auth.mock",
		Category:  contract.CategoryAuth,
		Summary:   "Mock auth",
		NewConfig: func() any { return &contract.EmptyConfig{} },
		NewPlugin: func() contract.Plugin { return schemaMockPlugin{"auth.mock"} },
	})

	bundle, err := config.BuildSchemaBundle(reg)
	if err != nil {
		t.Fatalf("BuildSchemaBundle: %v", err)
	}
	strict, err := schema.CompileAndValidateDraft202012(bundle.Strict)
	if err != nil {
		t.Fatalf("CompileAndValidateDraft202012: %v", err)
	}

	validProfile := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [
			{
				"id": "default",
				"auth": { "type": "auth.mock", "config": {} },
				"inbounds": [
					{
						"id": "lb-in",
						"transport": {
							"type": "transport.loopback",
							"config": { "channel_name": "main_1.0-ok", "queue_depth": 64 }
						}
					}
				],
				"upstreams": [
					{
						"id": "hub",
						"bootstrap_candidates": [
							{
								"id": "c-lb",
								"handler_type": "transport.loopback",
								"spec": { "channel_name": "peer_1.0-ok" }
							}
						]
					}
				]
			}
		]
	}`)
	inst, err := jv6.UnmarshalJSON(bytes.NewReader(validProfile))
	if err != nil {
		t.Fatalf("UnmarshalJSON valid: %v", err)
	}
	if err := strict.Validate(inst); err != nil {
		t.Fatalf("strict schema rejected valid transport.loopback config: %v", err)
	}

	// Invalid ListenerConfig.channel_name (contains '/')
	invalidInbound := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [
			{
				"id": "default",
				"auth": { "type": "auth.mock", "config": {} },
				"inbounds": [
					{
						"id": "lb-in",
						"transport": {
							"type": "transport.loopback",
							"config": { "channel_name": "bad/name" }
						}
					}
				]
			}
		]
	}`)
	instBadIn, err := jv6.UnmarshalJSON(bytes.NewReader(invalidInbound))
	if err != nil {
		t.Fatalf("UnmarshalJSON invalidInbound: %v", err)
	}
	if err := strict.Validate(instBadIn); err == nil {
		t.Fatal("strict schema should reject ListenerConfig.channel_name containing '/'")
	}

	// Invalid DialSpec.channel_name (> 64 chars)
	invalidDialSpec := []byte(`{
		"schema_version": "cwm.config/v1",
		"kind": "profile",
		"networks": [
			{
				"id": "default",
				"auth": { "type": "auth.mock", "config": {} },
				"upstreams": [
					{
						"id": "hub",
						"bootstrap_candidates": [
							{
								"id": "c-lb",
								"handler_type": "transport.loopback",
								"spec": { "channel_name": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
							}
						]
					}
				]
			}
		]
	}`)
	instBadSpec, err := jv6.UnmarshalJSON(bytes.NewReader(invalidDialSpec))
	if err != nil {
		t.Fatalf("UnmarshalJSON invalidDialSpec: %v", err)
	}
	if err := strict.Validate(instBadSpec); err == nil {
		t.Fatal("strict schema should reject DialSpec.channel_name longer than 64 chars")
	}
}
