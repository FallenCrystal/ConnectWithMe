package multipath

import (
	"encoding/binary"
	"errors"
	"fmt"

	"ConnectWithMe/core/model"
)

const (
	wireVersion uint8 = 1

	frameTypeProbePing   uint8 = 0x1
	frameTypeProbePong   uint8 = 0x2
	frameTypeStreamData  uint8 = 0x3
	frameTypeStreamAck   uint8 = 0x4
	frameTypeDatagram    uint8 = 0x5
	frameTypeExtDatagram uint8 = 0x6
	frameTypeLinkGoaway  uint8 = 0x7
	frameTypeARQSegment  uint8 = 0xF

	probeFrameSize      = 32
	streamDataHdrSize   = 16
	streamAckFrameSize  = 20
	datagramHdrSize     = 10
	extDatagramHdrSize  = 4
	linkGoawayFrameSize = 4
	arqSegmentHdrSize   = 1

	streamFlagMsgEnd uint8 = 0x01
	streamFlagFIN    uint8 = 0x02
	streamFlagEnvHdr uint8 = 0x04

	goawayReasonPruned   uint8 = 1
	goawayReasonShutdown uint8 = 2
	goawaySendCount            = 3
)

var (
	errShortFrame      = errors.New("mux.multipath: frame too short")
	errInvalidVersion  = errors.New("mux.multipath: unsupported frame version")
	errInvalidFrame    = errors.New("mux.multipath: malformed frame")
	errInvalidFrameLen = errors.New("mux.multipath: invalid fixed frame length")
)

func makeVersionType(typ uint8) uint8 {
	return (wireVersion << 4) | (typ & 0x0F)
}

func parseVersionType(b byte) (uint8, error) {
	if (b >> 4) != wireVersion {
		return 0, fmt.Errorf("%w: got %d", errInvalidVersion, b>>4)
	}
	return b & 0x0F, nil
}

type probeFrame struct {
	IsPong         bool
	Flags          uint8
	ProbeSeq       uint32
	OriginSentNano int64
	TxFrames       uint64
	RxFrames       uint64
}

func encodeProbeFrame(p probeFrame) *model.Buffer {
	buf := model.AcquireBuffer(probeFrameSize)
	b := buf.Bytes()
	typ := frameTypeProbePing
	if p.IsPong {
		typ = frameTypeProbePong
	}
	b[0] = makeVersionType(typ)
	b[1] = p.Flags
	b[2] = 0
	b[3] = 0
	binary.BigEndian.PutUint32(b[4:8], p.ProbeSeq)
	binary.BigEndian.PutUint64(b[8:16], uint64(p.OriginSentNano))
	binary.BigEndian.PutUint64(b[16:24], p.TxFrames)
	binary.BigEndian.PutUint64(b[24:32], p.RxFrames)
	return buf
}

func decodeProbeFrame(raw []byte) (probeFrame, error) {
	if len(raw) != probeFrameSize {
		return probeFrame{}, fmt.Errorf("%w: probe size %d != %d", errInvalidFrameLen, len(raw), probeFrameSize)
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		return probeFrame{}, err
	}
	if typ != frameTypeProbePing && typ != frameTypeProbePong {
		return probeFrame{}, fmt.Errorf("%w: unexpected probe type %d", errInvalidFrame, typ)
	}
	return probeFrame{
		IsPong:         typ == frameTypeProbePong,
		Flags:          raw[1],
		ProbeSeq:       binary.BigEndian.Uint32(raw[4:8]),
		OriginSentNano: int64(binary.BigEndian.Uint64(raw[8:16])),
		TxFrames:       binary.BigEndian.Uint64(raw[16:24]),
		RxFrames:       binary.BigEndian.Uint64(raw[24:32]),
	}, nil
}

type streamDataHeader struct {
	Flags     uint8
	ChannelID model.ChannelID
	Seq       uint64
}

func encodeStreamDataFrame(flags uint8, channelID model.ChannelID, seq uint64, payload []byte) *model.Buffer {
	buf := model.AcquireBuffer(streamDataHdrSize + len(payload))
	b := buf.Bytes()
	b[0] = makeVersionType(frameTypeStreamData)
	b[1] = flags
	b[2] = 0
	b[3] = 0
	binary.BigEndian.PutUint32(b[4:8], uint32(channelID))
	binary.BigEndian.PutUint64(b[8:16], seq)
	copy(b[16:], payload)
	return buf
}

func decodeStreamDataHeader(raw []byte) (streamDataHeader, error) {
	if len(raw) < streamDataHdrSize {
		return streamDataHeader{}, errShortFrame
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		return streamDataHeader{}, err
	}
	if typ != frameTypeStreamData {
		return streamDataHeader{}, fmt.Errorf("%w: unexpected stream data type %d", errInvalidFrame, typ)
	}
	return streamDataHeader{
		Flags:     raw[1],
		ChannelID: model.ChannelID(binary.BigEndian.Uint32(raw[4:8])),
		Seq:       binary.BigEndian.Uint64(raw[8:16]),
	}, nil
}

type streamAckFrame struct {
	Flags       uint8
	ChannelID   model.ChannelID
	CumSeq      uint64
	WindowBytes uint32
}

func encodeStreamAckFrame(channelID model.ChannelID, cumSeq uint64, windowBytes uint32) *model.Buffer {
	buf := model.AcquireBuffer(streamAckFrameSize)
	b := buf.Bytes()
	b[0] = makeVersionType(frameTypeStreamAck)
	b[1] = 0
	b[2] = 0
	b[3] = 0
	binary.BigEndian.PutUint32(b[4:8], uint32(channelID))
	binary.BigEndian.PutUint64(b[8:16], cumSeq)
	binary.BigEndian.PutUint32(b[16:20], windowBytes)
	return buf
}

func decodeStreamAckFrame(raw []byte) (streamAckFrame, error) {
	if len(raw) != streamAckFrameSize {
		return streamAckFrame{}, fmt.Errorf("%w: stream ack size %d != %d", errInvalidFrameLen, len(raw), streamAckFrameSize)
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		return streamAckFrame{}, err
	}
	if typ != frameTypeStreamAck {
		return streamAckFrame{}, fmt.Errorf("%w: unexpected stream ack type %d", errInvalidFrame, typ)
	}
	return streamAckFrame{
		Flags:       raw[1],
		ChannelID:   model.ChannelID(binary.BigEndian.Uint32(raw[4:8])),
		CumSeq:      binary.BigEndian.Uint64(raw[8:16]),
		WindowBytes: binary.BigEndian.Uint32(raw[16:20]),
	}, nil
}

type datagramHeader struct {
	Flags      uint8
	ChannelID  model.ChannelID
	DatagramID uint16
	FragIdx    uint8
	FragTotal  uint8
}

func encodeDatagramFrame(channelID model.ChannelID, dgramID uint16, fragIdx, fragTotal uint8, payload []byte) *model.Buffer {
	buf := model.AcquireBuffer(datagramHdrSize + len(payload))
	b := buf.Bytes()
	b[0] = makeVersionType(frameTypeDatagram)
	b[1] = 0
	binary.BigEndian.PutUint32(b[2:6], uint32(channelID))
	binary.BigEndian.PutUint16(b[6:8], dgramID)
	b[8] = fragIdx
	b[9] = fragTotal
	copy(b[10:], payload)
	return buf
}

func decodeDatagramHeader(raw []byte) (datagramHeader, error) {
	if len(raw) < datagramHdrSize {
		return datagramHeader{}, errShortFrame
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		return datagramHeader{}, err
	}
	if typ != frameTypeDatagram {
		return datagramHeader{}, fmt.Errorf("%w: unexpected datagram type %d", errInvalidFrame, typ)
	}
	return datagramHeader{
		Flags:      raw[1],
		ChannelID:  model.ChannelID(binary.BigEndian.Uint32(raw[2:6])),
		DatagramID: binary.BigEndian.Uint16(raw[6:8]),
		FragIdx:    raw[8],
		FragTotal:  raw[9],
	}, nil
}

func encodeExtDatagramFrame(extID model.ExtFrameID, payload *model.Buffer) *model.Buffer {
	hdr := payload.Prepend(extDatagramHdrSize)
	hdr[0] = makeVersionType(frameTypeExtDatagram)
	hdr[1] = 0
	binary.BigEndian.PutUint16(hdr[2:4], uint16(extID))
	return payload
}

func decodeExtDatagramHeader(raw []byte) (uint8, model.ExtFrameID, error) {
	if len(raw) < extDatagramHdrSize {
		return 0, 0, errShortFrame
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		return 0, 0, err
	}
	if typ != frameTypeExtDatagram {
		return 0, 0, fmt.Errorf("%w: unexpected ext datagram type %d", errInvalidFrame, typ)
	}
	return raw[1], model.ExtFrameID(binary.BigEndian.Uint16(raw[2:4])), nil
}

func encodeLinkGoawayFrame(reason uint8) *model.Buffer {
	buf := model.AcquireBuffer(linkGoawayFrameSize)
	b := buf.Bytes()
	b[0] = makeVersionType(frameTypeLinkGoaway)
	b[1] = reason
	b[2] = 0
	b[3] = 0
	return buf
}

func decodeLinkGoawayFrame(raw []byte) (uint8, error) {
	if len(raw) != linkGoawayFrameSize {
		return 0, fmt.Errorf("%w: link goaway size %d != %d", errInvalidFrameLen, len(raw), linkGoawayFrameSize)
	}
	typ, err := parseVersionType(raw[0])
	if err != nil {
		return 0, err
	}
	if typ != frameTypeLinkGoaway {
		return 0, fmt.Errorf("%w: unexpected link goaway type %d", errInvalidFrame, typ)
	}
	return raw[1], nil
}
