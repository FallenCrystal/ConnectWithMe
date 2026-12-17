package model

type DeliverySemantic string

const (
	DeliveryReliableOrdered   DeliverySemantic = "reliable_ordered"   // Reliable, ordered byte stream
	DeliveryReliableMessage   DeliverySemantic = "reliable_message"   // Reliable, ordered discrete messages with Envelope headers
	DeliveryUnreliableMessage DeliverySemantic = "unreliable_message" // Unreliable, head-of-line-free discrete messages
)

const (
	ProtoRawBytes    = "raw/bytes"
	ProtoRawDatagram = "raw/datagram"
)

// ServiceDescriptor describes a published logical service, uniquely keyed by (OwnerNode, ServiceID).
type ServiceDescriptor struct {
	ServiceID      ServiceID        `json:"service_id"`
	OwnerNode      NodeID           `json:"owner_node"`
	Kind           string           `json:"kind"`
	Delivery       DeliverySemantic `json:"delivery"`
	AcceptedProtos []string         `json:"accepted_protos"`
	Metadata       map[string]any   `json:"metadata,omitempty"`
	Version        uint64           `json:"version"`
}
