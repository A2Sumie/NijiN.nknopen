// Package sapp implements the clean-room NKNS v1 framed binary RPC protocol,
// cross-platform serial/socket/usbfs transports, full NOR+NAND backup client,
// and an in-memory deterministic simulator for end-to-end verification.
package sapp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// NKNS v1 binary framing constants.
const (
	FrameMagic           = "NKNS"
	ProtoVersion   uint8 = 0x01
	HeaderSize           = 16
	TrailerSize          = 4
	MinFrameSize         = HeaderSize + TrailerSize
	MaxPayloadLen        = 65536
	MaxNorReadLen        = 4096
	MaxNorReadFastLen    = 16384 // 16 KiB: fits cleanly inside macOS AppleUSBCDC TTY ring buffer
	MaxNandPhysMulti     = 8     // 8 * 2112 = 16896 B: avoids Darwin TTY overflow on long dumps
	MaxNandLogicalMulti  = 8     // 8 * 2048 = 16384 B
	MaxNorPageLen        = 256
	MaxMemReadLen        = 1024
	MinMemReadLen        = 4
	CapFastBulk   uint16 = 0x0400 // 64 KiB NOR_READ + NOR_CRC32 + multi-page NAND
	CapNorErase4K uint16 = 0x0800 // 4 KiB subsector erase (0x210B0001) for surgical stub install
	CapDispDebug  uint16 = 0x1000 // MEM_WRITE (0x0031) + DISP_CTRL (0x0050) + DISP_BUS (0x0051)
)

// Frame flags.
const (
	FlagResp uint8 = 1 << 0 // camera -> host response
	FlagErr  uint8 = 1 << 1 // error payload follows
	FlagMore uint8 = 1 << 2 // multi-frame continuation
)

// NOR erase/program flags.
const (
	FlagAllowTailDanger uint32 = 1 << 0
)

// NKNS v1 opcodes.
const (
	OpHello           uint16 = 0x0001
	OpStatus          uint16 = 0x0002
	OpNorRead         uint16 = 0x0010
	OpNorHash         uint16 = 0x0011
	OpNorEraseUnit    uint16 = 0x0012
	OpNorProgramPage  uint16 = 0x0013
	OpNorVerifyBoot        uint16 = 0x0014
	OpNorCRC32             uint16 = 0x0015
	OpNorErase4K           uint16 = 0x0016
	OpNandInfo             uint16 = 0x0020
	OpNandReadPhys         uint16 = 0x0021
	OpNandReadLogical      uint16 = 0x0022
	OpNandReadPhysMulti    uint16 = 0x0023
	OpNandReadLogicalMulti uint16 = 0x0024
	OpMemRead         uint16 = 0x0030
	OpMemWrite        uint16 = 0x0031
	OpCardInfo        uint16 = 0x0040
	OpCardRunRecovery uint16 = 0x0041
	OpCardBackup      uint16 = 0x0042
	OpDispCtrl        uint16 = 0x0050
	OpDispBus         uint16 = 0x0051
)

// OpDispCtrl actions.
const (
	DispActionStatus      uint8 = 0
	DispActionInit        uint8 = 1
	DispActionPattern     uint8 = 2
	DispActionBacklight   uint8 = 3
	DispActionOff         uint8 = 4
	DispActionPresent     uint8 = 5
	DispActionPanelReinit uint8 = 6
	DispActionSolidRGB    uint8 = 8
)

// OpDispBus modes.
const (
	DispBusSPI9Send  uint8 = 0
	DispBusI2C0Write uint8 = 1
	DispBusI2C0Read  uint8 = 2
)

// Card backup scope bitmask for OpCardBackup (0x0042).
const (
	CardBackupNANDPhys    uint32 = 1 << 0
	CardBackupNANDLogical uint32 = 1 << 1
	CardBackupNOR         uint32 = 1 << 2
	CardBackupAll         uint32 = CardBackupNANDPhys | CardBackupNANDLogical | CardBackupNOR
)

// StatusCode identifies NKNS v1 target error statuses.
type StatusCode uint32

const (
	StatusOK            StatusCode = 0
	StatusBadArg        StatusCode = 1
	StatusUnsupported   StatusCode = 2
	StatusDangerBlocked StatusCode = 3
	StatusCRCMismatch   StatusCode = 4
	StatusIOError       StatusCode = 5
	StatusVerifyFailed  StatusCode = 6
	StatusMediaNotReady StatusCode = 7
	StatusFaultTrapped  StatusCode = 8
	StatusBadImage      StatusCode = 9
)

// String returns the canonical status code name.
func (s StatusCode) String() string {
	switch s {
	case StatusOK:
		return "OK"
	case StatusBadArg:
		return "BAD_ARG"
	case StatusUnsupported:
		return "UNSUPPORTED"
	case StatusDangerBlocked:
		return "DANGER_BLOCKED"
	case StatusCRCMismatch:
		return "CRC_MISMATCH"
	case StatusIOError:
		return "IO_ERROR"
	case StatusVerifyFailed:
		return "VERIFY_FAILED"
	case StatusMediaNotReady:
		return "MEDIA_NOT_READY"
	case StatusFaultTrapped:
		return "FAULT_TRAPPED"
	case StatusBadImage:
		return "BAD_IMAGE"
	default:
		return fmt.Sprintf("STATUS_%d", uint32(s))
	}
}

// Sentinel framing errors.
var (
	ErrBadMagic       = errors.New("sapp: invalid NKNS frame magic")
	ErrBadVersion     = errors.New("sapp: unsupported NKNS protocol version")
	ErrPayloadTooLong = errors.New("sapp: NKNS payload exceeds 65536 bytes")
	ErrFrameTooShort  = errors.New("sapp: NKNS frame truncated")
	ErrFrameCRC       = errors.New("sapp: NKNS frame CRC32 mismatch")
	ErrFrameLength    = errors.New("sapp: NKNS frame length mismatch")
	ErrSeqMismatch    = errors.New("sapp: NKNS response sequence mismatch")
	ErrOpcodeMismatch = errors.New("sapp: NKNS response opcode mismatch")
	ErrNotResponse    = errors.New("sapp: NKNS frame missing RESP flag")
	ErrVerifyFailed   = errors.New("sapp: end-to-end readback/hash verification failed")
)

// Frame is one NKNS v1 wire frame.
type Frame struct {
	Version uint8
	Flags   uint8
	Opcode  uint16
	Seq     uint32
	Payload []byte
}

// ProtoError represents an ERR response returned by an NKNS target.
type ProtoError struct {
	Code     StatusCode
	Detail   string
	HasFault bool
	ESR      uint64
	FAR      uint64
	ELR      uint64
}

func (e *ProtoError) Error() string {
	if e.HasFault {
		if e.Detail != "" {
			return fmt.Sprintf("nkns %s (%d): esr=0x%016x far=0x%016x elr=0x%016x (%s)",
				e.Code, uint32(e.Code), e.ESR, e.FAR, e.ELR, e.Detail)
		}
		return fmt.Sprintf("nkns %s (%d): esr=0x%016x far=0x%016x elr=0x%016x",
			e.Code, uint32(e.Code), e.ESR, e.FAR, e.ELR)
	}
	if e.Detail != "" {
		return fmt.Sprintf("nkns %s (%d): %s", e.Code, uint32(e.Code), e.Detail)
	}
	return fmt.Sprintf("nkns %s (%d)", e.Code, uint32(e.Code))
}

// EncodeErrorPayload builds a standard NKNS error payload: u32 status + UTF-8 detail.
func EncodeErrorPayload(code StatusCode, detail string) []byte {
	out := make([]byte, 4+len(detail))
	binary.LittleEndian.PutUint32(out[0:4], uint32(code))
	copy(out[4:], detail)
	return out
}

// EncodeFaultPayload builds a FAULT_TRAPPED error payload carrying u32 status,
// u64 ESR, u64 FAR, u64 ELR, and optional UTF-8 detail.
func EncodeFaultPayload(esr, far, elr uint64, detail string) []byte {
	out := make([]byte, 4+24+len(detail))
	binary.LittleEndian.PutUint32(out[0:4], uint32(StatusFaultTrapped))
	binary.LittleEndian.PutUint64(out[4:12], esr)
	binary.LittleEndian.PutUint64(out[12:20], far)
	binary.LittleEndian.PutUint64(out[20:28], elr)
	copy(out[28:], detail)
	return out
}

// DecodeErrorPayload decodes an ERR frame payload into a ProtoError.
func DecodeErrorPayload(payload []byte) *ProtoError {
	if len(payload) < 4 {
		return &ProtoError{Code: StatusIOError, Detail: "truncated error payload"}
	}
	code := StatusCode(binary.LittleEndian.Uint32(payload[0:4]))
	rest := payload[4:]
	if code == StatusFaultTrapped && len(rest) >= 24 {
		return &ProtoError{
			Code:     code,
			HasFault: true,
			ESR:      binary.LittleEndian.Uint64(rest[0:8]),
			FAR:      binary.LittleEndian.Uint64(rest[8:16]),
			ELR:      binary.LittleEndian.Uint64(rest[16:24]),
			Detail:   string(rest[24:]),
		}
	}
	return &ProtoError{
		Code:   code,
		Detail: string(rest),
	}
}

// EncodeFrame serializes f into NKNS v1 wire bytes including trailing IEEE CRC-32.
func EncodeFrame(f Frame) ([]byte, error) {
	if len(f.Payload) > MaxPayloadLen {
		return nil, fmt.Errorf("%w: %d", ErrPayloadTooLong, len(f.Payload))
	}
	ver := f.Version
	if ver == 0 {
		ver = ProtoVersion
	}
	if ver != ProtoVersion {
		return nil, fmt.Errorf("%w: 0x%02x", ErrBadVersion, ver)
	}

	n := len(f.Payload)
	buf := make([]byte, HeaderSize+n+TrailerSize)
	copy(buf[0:4], FrameMagic)
	buf[4] = ver
	buf[5] = f.Flags
	binary.LittleEndian.PutUint16(buf[6:8], f.Opcode)
	binary.LittleEndian.PutUint32(buf[8:12], f.Seq)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(n))
	copy(buf[16:16+n], f.Payload)
	crc := crc32.ChecksumIEEE(buf[:16+n])
	binary.LittleEndian.PutUint32(buf[16+n:20+n], crc)
	return buf, nil
}

// DecodeFrame validates and parses a single complete NKNS v1 wire frame.
func DecodeFrame(raw []byte) (Frame, error) {
	if len(raw) < MinFrameSize {
		return Frame{}, fmt.Errorf("%w: %d bytes", ErrFrameTooShort, len(raw))
	}
	if string(raw[0:4]) != FrameMagic {
		return Frame{}, fmt.Errorf("%w: %x", ErrBadMagic, raw[0:4])
	}
	ver := raw[4]
	if ver != ProtoVersion {
		return Frame{}, fmt.Errorf("%w: 0x%02x", ErrBadVersion, ver)
	}
	payLen := binary.LittleEndian.Uint32(raw[12:16])
	if payLen > MaxPayloadLen {
		return Frame{}, fmt.Errorf("%w: %d", ErrPayloadTooLong, payLen)
	}
	wantLen := HeaderSize + int(payLen) + TrailerSize
	if len(raw) != wantLen {
		return Frame{}, fmt.Errorf("%w: got %d want %d", ErrFrameLength, len(raw), wantLen)
	}

	wantCRC := binary.LittleEndian.Uint32(raw[HeaderSize+payLen : wantLen])
	gotCRC := crc32.ChecksumIEEE(raw[:HeaderSize+payLen])
	if gotCRC != wantCRC {
		return Frame{}, fmt.Errorf("%w: got 0x%08x want 0x%08x", ErrFrameCRC, gotCRC, wantCRC)
	}

	payload := make([]byte, payLen)
	copy(payload, raw[HeaderSize:HeaderSize+payLen])
	return Frame{
		Version: ver,
		Flags:   raw[5],
		Opcode:  binary.LittleEndian.Uint16(raw[6:8]),
		Seq:     binary.LittleEndian.Uint32(raw[8:12]),
		Payload: payload,
	}, nil
}

// WriteFrame encodes f and writes all bytes to w.
func WriteFrame(w io.Writer, f Frame) error {
	raw, err := EncodeFrame(f)
	if err != nil {
		return err
	}
	written := 0
	for written < len(raw) {
		n, err := w.Write(raw[written:])
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		written += n
	}
	return nil
}

// ReadFrame reads and verifies one complete NKNS v1 frame from r.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if string(hdr[0:4]) != FrameMagic {
		return Frame{}, fmt.Errorf("%w: %x", ErrBadMagic, hdr[0:4])
	}
	if hdr[4] != ProtoVersion {
		return Frame{}, fmt.Errorf("%w: 0x%02x", ErrBadVersion, hdr[4])
	}
	payLen := binary.LittleEndian.Uint32(hdr[12:16])
	if payLen > MaxPayloadLen {
		return Frame{}, fmt.Errorf("%w: %d", ErrPayloadTooLong, payLen)
	}

	full := make([]byte, HeaderSize+int(payLen)+TrailerSize)
	copy(full[:HeaderSize], hdr[:])
	if _, err := io.ReadFull(r, full[HeaderSize:]); err != nil {
		return Frame{}, err
	}
	return DecodeFrame(full)
}
