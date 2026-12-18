package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"ConnectWithMe/core/contract"
)

const frameHeaderSize = 4

// WriteFrame writes a single 4-byte big-endian length-prefixed frame to w.
// Rejects empty payloads or payloads exceeding maxPayload.
func WriteFrame(w io.Writer, payload []byte, maxPayload int) error {
	maxPayload = NormalizeMaxPayload(maxPayload)
	if len(payload) == 0 {
		return errors.New("bridge: cannot write empty frame")
	}
	if len(payload) > maxPayload {
		return fmt.Errorf("bridge: frame size %d exceeds max %d: %w", len(payload), maxPayload, contract.ErrFrameTooLarge)
	}

	var hdr [frameHeaderSize]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))

	if len(payload) <= 4092 {
		var buf [4096]byte
		copy(buf[:frameHeaderSize], hdr[:])
		copy(buf[frameHeaderSize:], payload)
		return writeFull(w, buf[:frameHeaderSize+len(payload)])
	}
	if err := writeFull(w, hdr[:]); err != nil {
		return err
	}
	return writeFull(w, payload)
}

// ReadFrame reads a single 4-byte big-endian length-prefixed frame from r.
// Validates the length header strictly against maxPayload before allocating memory.
func ReadFrame(r io.Reader, maxPayload int) ([]byte, error) {
	maxPayload = NormalizeMaxPayload(maxPayload)

	var hdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return nil, errors.New("bridge: received zero-length frame")
	}
	if uint64(n) > uint64(maxPayload) {
		return nil, fmt.Errorf("bridge: incoming frame size %d exceeds max %d: %w", n, maxPayload, contract.ErrFrameTooLarge)
	}

	buf := make([]byte, int(n))
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
