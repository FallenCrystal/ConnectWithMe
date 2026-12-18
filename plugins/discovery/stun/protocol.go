package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// HeaderSize is the fixed RFC 5389 STUN header length in bytes.
	HeaderSize = 20
	// TransactionIDSize is the RFC 5389 96-bit transaction ID length in bytes.
	TransactionIDSize = 12
	// MagicCookie is the RFC 5389 fixed magic cookie value at bytes 4..7.
	MagicCookie uint32 = 0x2112A442

	// MsgTypeBindingRequest is the RFC 5389 Binding Request message type.
	MsgTypeBindingRequest uint16 = 0x0001
	// MsgTypeBindingSuccess is the RFC 5389 Binding Success Response message type.
	MsgTypeBindingSuccess uint16 = 0x0101
	// MsgTypeBindingError is the RFC 5389 Binding Error Response message type.
	MsgTypeBindingError uint16 = 0x0111

	// AttrMappedAddress is RFC 5389 MAPPED-ADDRESS (0x0001).
	AttrMappedAddress uint16 = 0x0001
	// AttrErrorCode is RFC 5389 ERROR-CODE (0x0009).
	AttrErrorCode uint16 = 0x0009
	// AttrXORMappedAddress is RFC 5389 XOR-MAPPED-ADDRESS (0x0020).
	AttrXORMappedAddress uint16 = 0x0020
	// AttrXORMappedAddressLegacy is the pre-RFC 5389 draft XOR-MAPPED-ADDRESS (0x8020).
	AttrXORMappedAddressLegacy uint16 = 0x8020

	familyIPv4 byte = 0x01
	familyIPv6 byte = 0x02
)

var (
	// ErrInvalidSTUNPacket indicates a malformed or non-STUN packet.
	ErrInvalidSTUNPacket = errors.New("discovery.stun: invalid STUN packet")
	// ErrTxIDMismatch indicates the response transaction ID does not match the request.
	ErrTxIDMismatch = errors.New("discovery.stun: transaction ID mismatch")
	// ErrNoMappedAddress indicates the STUN response contained no valid mapped address attribute.
	ErrNoMappedAddress = errors.New("discovery.stun: no valid mapped address in response")
)

// ServerError represents an RFC 5389 Binding Error Response returned by a STUN server.
type ServerError struct {
	Code   int
	Reason string
}

func (e *ServerError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("discovery.stun: server returned STUN error %d (%s)", e.Code, e.Reason)
	}
	return fmt.Sprintf("discovery.stun: server returned STUN error %d", e.Code)
}

// NewTransactionID generates a cryptographically random 96-bit RFC 5389 transaction ID.
func NewTransactionID() ([TransactionIDSize]byte, error) {
	var txID [TransactionIDSize]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return txID, err
	}
	return txID, nil
}

// BuildBindingRequest encodes a 20-byte RFC 5389 STUN Binding Request.
func BuildBindingRequest(txID [TransactionIDSize]byte) []byte {
	pkt := make([]byte, HeaderSize)
	binary.BigEndian.PutUint16(pkt[0:2], MsgTypeBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], MagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt
}

// IsSTUNResponseHeader checks whether pkt starts with a valid RFC 5389 Binding Success
// or Binding Error Response header (top two bits zero, magic cookie 0x2112A442 at bytes 4..7)
// and extracts the 12-byte transaction ID at bytes 8..19.
func IsSTUNResponseHeader(pkt []byte) ([TransactionIDSize]byte, bool) {
	var txID [TransactionIDSize]byte
	if len(pkt) < HeaderSize {
		return txID, false
	}
	if pkt[0]&0xC0 != 0 {
		return txID, false
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != MagicCookie {
		return txID, false
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != MsgTypeBindingSuccess && msgType != MsgTypeBindingError {
		return txID, false
	}
	copy(txID[:], pkt[8:20])
	return txID, true
}

// ParseBindingRequest validates an RFC 5389 STUN Binding Request and returns its transaction ID.
func ParseBindingRequest(pkt []byte) ([TransactionIDSize]byte, error) {
	var txID [TransactionIDSize]byte
	if len(pkt) < HeaderSize {
		return txID, ErrInvalidSTUNPacket
	}
	if pkt[0]&0xC0 != 0 {
		return txID, ErrInvalidSTUNPacket
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != MsgTypeBindingRequest {
		return txID, ErrInvalidSTUNPacket
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen%4 != 0 || HeaderSize+msgLen > len(pkt) {
		return txID, ErrInvalidSTUNPacket
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != MagicCookie {
		return txID, ErrInvalidSTUNPacket
	}
	copy(txID[:], pkt[8:20])
	return txID, nil
}

// ParseBindingResponse parses an RFC 5389 STUN Binding Response matching expectedTxID.
// It prefers XOR-MAPPED-ADDRESS (0x0020) over legacy XOR-MAPPED-ADDRESS (0x8020) and MAPPED-ADDRESS (0x0001).
func ParseBindingResponse(pkt []byte, expectedTxID [TransactionIDSize]byte) (netip.AddrPort, error) {
	if len(pkt) < HeaderSize {
		return netip.AddrPort{}, ErrInvalidSTUNPacket
	}
	if pkt[0]&0xC0 != 0 {
		return netip.AddrPort{}, ErrInvalidSTUNPacket
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != MagicCookie {
		return netip.AddrPort{}, ErrInvalidSTUNPacket
	}
	var gotTxID [TransactionIDSize]byte
	copy(gotTxID[:], pkt[8:20])
	if gotTxID != expectedTxID {
		return netip.AddrPort{}, ErrTxIDMismatch
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if msgLen%4 != 0 || HeaderSize+msgLen > len(pkt) {
		return netip.AddrPort{}, ErrInvalidSTUNPacket
	}

	msgType := binary.BigEndian.Uint16(pkt[0:2])
	attrsEnd := HeaderSize + msgLen

	if msgType == MsgTypeBindingError {
		code, reason := parseErrorCodeAttr(pkt[HeaderSize:attrsEnd])
		return netip.AddrPort{}, &ServerError{Code: code, Reason: reason}
	}
	if msgType != MsgTypeBindingSuccess {
		return netip.AddrPort{}, fmt.Errorf("%w: unexpected message type 0x%04x", ErrInvalidSTUNPacket, msgType)
	}

	var xorAddr, legacyXORAddr, mappedAddr netip.AddrPort
	var hasXOR, hasLegacyXOR, hasMapped bool

	for off := HeaderSize; off < attrsEnd; {
		if off+4 > attrsEnd {
			return netip.AddrPort{}, ErrInvalidSTUNPacket
		}
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > attrsEnd {
			return netip.AddrPort{}, ErrInvalidSTUNPacket
		}
		val := pkt[valStart:valEnd]

		switch attrType {
		case AttrXORMappedAddress:
			if ap, ok := decodeAddressAttr(val, true, pkt[4:20]); ok {
				xorAddr = ap
				hasXOR = true
			}
		case AttrXORMappedAddressLegacy:
			if ap, ok := decodeAddressAttr(val, true, pkt[4:20]); ok {
				legacyXORAddr = ap
				hasLegacyXOR = true
			}
		case AttrMappedAddress:
			if ap, ok := decodeAddressAttr(val, false, nil); ok {
				mappedAddr = ap
				hasMapped = true
			}
		}

		padded := (attrLen + 3) &^ 3
		off = valStart + padded
	}

	var chosen netip.AddrPort
	switch {
	case hasXOR:
		chosen = xorAddr
	case hasLegacyXOR:
		chosen = legacyXORAddr
	case hasMapped:
		chosen = mappedAddr
	default:
		return netip.AddrPort{}, ErrNoMappedAddress
	}

	norm := netip.AddrPortFrom(chosen.Addr().Unmap().WithZone(""), chosen.Port())
	if !isUsableMappedAddr(norm) {
		return netip.AddrPort{}, ErrNoMappedAddress
	}
	return norm, nil
}

func isUsableMappedAddr(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	ip := ap.Addr()
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.Is4() && ip.As4()[0] == 0 {
		return false
	}
	return true
}

// BuildBindingSuccessResponse encodes an RFC 5389 Binding Success Response containing
// either XOR-MAPPED-ADDRESS (when useXOR is true) or MAPPED-ADDRESS (when useXOR is false).
func BuildBindingSuccessResponse(txID [TransactionIDSize]byte, addr netip.AddrPort, useXOR bool) ([]byte, error) {
	if !addr.IsValid() || addr.Port() == 0 {
		return nil, fmt.Errorf("discovery.stun: invalid mapped address %v", addr)
	}
	ip := addr.Addr().Unmap()
	port := addr.Port()

	var attrType uint16 = AttrMappedAddress
	if useXOR {
		attrType = AttrXORMappedAddress
	}

	var magicAndTx [16]byte
	binary.BigEndian.PutUint32(magicAndTx[0:4], MagicCookie)
	copy(magicAndTx[4:16], txID[:])

	var val []byte
	if ip.Is4() {
		a4 := ip.As4()
		val = make([]byte, 8)
		val[0] = 0x00
		val[1] = familyIPv4
		encPort := port
		if useXOR {
			encPort ^= uint16(MagicCookie >> 16)
			for i := 0; i < 4; i++ {
				a4[i] ^= magicAndTx[i]
			}
		}
		binary.BigEndian.PutUint16(val[2:4], encPort)
		copy(val[4:8], a4[:])
	} else {
		a16 := ip.As16()
		val = make([]byte, 20)
		val[0] = 0x00
		val[1] = familyIPv6
		encPort := port
		if useXOR {
			encPort ^= uint16(MagicCookie >> 16)
			for i := 0; i < 16; i++ {
				a16[i] ^= magicAndTx[i]
			}
		}
		binary.BigEndian.PutUint16(val[2:4], encPort)
		copy(val[4:20], a16[:])
	}

	attrTotal := 4 + len(val)
	pkt := make([]byte, HeaderSize+attrTotal)
	binary.BigEndian.PutUint16(pkt[0:2], MsgTypeBindingSuccess)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(attrTotal))
	binary.BigEndian.PutUint32(pkt[4:8], MagicCookie)
	copy(pkt[8:20], txID[:])

	binary.BigEndian.PutUint16(pkt[HeaderSize:HeaderSize+2], attrType)
	binary.BigEndian.PutUint16(pkt[HeaderSize+2:HeaderSize+4], uint16(len(val)))
	copy(pkt[HeaderSize+4:], val)
	return pkt, nil
}

// BuildBindingErrorResponse encodes an RFC 5389 Binding Error Response with an ERROR-CODE attribute.
func BuildBindingErrorResponse(txID [TransactionIDSize]byte, code int, reason string) []byte {
	class := byte((code / 100) & 0x07)
	number := byte(code % 100)
	valLen := 4 + len(reason)
	paddedValLen := (valLen + 3) &^ 3
	msgLen := 4 + paddedValLen

	pkt := make([]byte, HeaderSize+msgLen)
	binary.BigEndian.PutUint16(pkt[0:2], MsgTypeBindingError)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(msgLen))
	binary.BigEndian.PutUint32(pkt[4:8], MagicCookie)
	copy(pkt[8:20], txID[:])

	binary.BigEndian.PutUint16(pkt[HeaderSize:HeaderSize+2], AttrErrorCode)
	binary.BigEndian.PutUint16(pkt[HeaderSize+2:HeaderSize+4], uint16(valLen))
	pkt[HeaderSize+6] = class
	pkt[HeaderSize+7] = number
	copy(pkt[HeaderSize+8:], reason)
	return pkt
}

func decodeAddressAttr(val []byte, xor bool, xorMask []byte) (netip.AddrPort, bool) {
	if len(val) < 4 {
		return netip.AddrPort{}, false
	}
	family := val[1]
	port := binary.BigEndian.Uint16(val[2:4])
	if xor {
		port ^= uint16(MagicCookie >> 16)
	}
	if port == 0 {
		return netip.AddrPort{}, false
	}

	switch family {
	case familyIPv4:
		if len(val) != 8 {
			return netip.AddrPort{}, false
		}
		var a4 [4]byte
		copy(a4[:], val[4:8])
		if xor {
			for i := 0; i < 4; i++ {
				a4[i] ^= xorMask[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom4(a4), port), true
	case familyIPv6:
		if len(val) != 20 {
			return netip.AddrPort{}, false
		}
		var a16 [16]byte
		copy(a16[:], val[4:20])
		if xor {
			for i := 0; i < 16; i++ {
				a16[i] ^= xorMask[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(a16).Unmap(), port), true
	default:
		return netip.AddrPort{}, false
	}
}

func parseErrorCodeAttr(attrs []byte) (int, string) {
	for off := 0; off+4 <= len(attrs); {
		attrType := binary.BigEndian.Uint16(attrs[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(attrs[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > len(attrs) {
			break
		}
		if attrType == AttrErrorCode && attrLen >= 4 {
			class := int(attrs[valStart+2] & 0x07)
			number := int(attrs[valStart+3])
			reason := string(attrs[valStart+4 : valEnd])
			return class*100 + number, reason
		}
		off = valStart + ((attrLen + 3) &^ 3)
	}
	return 0, ""
}
