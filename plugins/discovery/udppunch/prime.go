package udppunch

import (
	"crypto/rand"
	"encoding/binary"

	"ConnectWithMe/core/model"
)

const (
	udpHeaderBytes = 5
	udpTypePrime   = 0x04
	maxPrimePad    = 16
)

// Role identifies a peer's deterministically elected role in coordinated UDP hole punching.
type Role string

const (
	// RoleInitiator dials the peer via transport.udp using the shared PacketSocket after priming.
	RoleInitiator Role = "initiator"
	// RoleResponder emits PRIME packets on the shared PacketSocket to open its NAT pinhole for the Initiator.
	RoleResponder Role = "responder"
)

// ElectRole deterministically elects hole-punching roles by lexicographical NodeID comparison.
// The lexicographically smaller NodeID acts as Initiator (dialer), while the larger NodeID
// acts as Responder (NAT pinhole primer), preventing simultaneous-dial races.
func ElectRole(local, peer model.NodeID) Role {
	if local < peer {
		return RoleInitiator
	}
	return RoleResponder
}

// BuildPrimePacket constructs an 04 §6.1 transport.udp PRIME packet:
// [4B random LinkToken (not 0 or 0xFFFFFFFF)][1B 0x04][0..16B random padding].
// Receivers silently drop PRIME packets without allocating state while the sender's NAT
// records an outbound pinhole mapping.
func BuildPrimePacket() ([]byte, error) {
	tok, err := randomLinkToken()
	if err != nil {
		return nil, err
	}
	var lenByte [1]byte
	if _, err := rand.Read(lenByte[:]); err != nil {
		return nil, err
	}
	padLen := int(lenByte[0]) % (maxPrimePad + 1)

	pkt := make([]byte, udpHeaderBytes+padLen)
	binary.BigEndian.PutUint32(pkt[0:4], tok)
	pkt[4] = udpTypePrime
	if padLen > 0 {
		if _, err := rand.Read(pkt[udpHeaderBytes:]); err != nil {
			return nil, err
		}
	}
	return pkt, nil
}

// IsPrimePacket checks whether pkt conforms to the 04 §6.1 PRIME wire format.
func IsPrimePacket(pkt []byte) bool {
	if len(pkt) < udpHeaderBytes || len(pkt) > udpHeaderBytes+maxPrimePad {
		return false
	}
	if pkt[4] != udpTypePrime {
		return false
	}
	tok := binary.BigEndian.Uint32(pkt[0:4])
	return tok != 0 && tok != 0xFFFFFFFF
}

func randomLinkToken() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		tok := binary.BigEndian.Uint32(b[:])
		if tok != 0 && tok != 0xFFFFFFFF {
			return tok, nil
		}
	}
}
