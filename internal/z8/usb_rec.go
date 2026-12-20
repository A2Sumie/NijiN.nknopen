// SPDX-License-Identifier: Apache-2.0
// Clean-room host consumer for Nikon Z 8 (v3.12 / SC2007) Target B2 Host-SSD
// External Video Recording over vendor PTP opcode 0x94F2 (NKNPTP_OP_VIDSTREAM).
//
// Wire layout matches docs/Z8_UVC_AND_SSD_IMPL_DESIGN.md Section 5.2 byte-for-byte:
//   - Subcommands: ARM (0x01), PULL (0x02), STATUS (0x03), FLUSH_ACK (0x04), DISARM (0x05)
//   - 64-byte nkn_usbrec_pkt_hdr_t ("NURC", v1, IEEE CRC-32 over [0x00..0x23])
//   - 32-byte nkn_usbrec_rec_hdr_t ("URER", 64-byte DMA aligned) for OPEN,
//     WRITE_DATA, SEEK_PATCH, CLOSE, and ELEM_PKT records.
//
// Zero camera firmware bytes are embedded. Recording preflight enforces Shooting
// Priority (thermal-gated via SetUSBPrioShooting), 0x9435(1) Application Mode,
// optional USB link-speed bitrate verification, and mandatory WithUSBPrioPreserve
// auto-cool Transfer Priority restore on normal exit, error, or SIGINT.
package z8

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// Frozen 0x94F2 (NKNPTP_OP_VIDSTREAM) wire protocol constants.
const (
	NKNPTPOpVidStream uint16 = 0x94F2

	// 0x94F2 P1 subcommands (Table 5.1).
	USBRecSubArm      uint32 = 0x01 // Device -> Host (64 B status)
	USBRecSubPull     uint32 = 0x02 // Device -> Host (64 B hdr + 0..16 MiB payload)
	USBRecSubStatus   uint32 = 0x03 // Device -> Host (64 B status)
	USBRecSubFlushAck uint32 = 0x04 // No Data (PTP OK)
	USBRecSubDisarm   uint32 = 0x05 // Device -> Host (64 B status)

	// Recording mode selector (ARM P2).
	USBRecModeCardTee  uint32 = 0 // Write to card AND stream to host SSD
	USBRecModeCardless uint32 = 1 // Bypass card via 3 interlocks; stream to host SSD only

	// ARM P5 flags.
	USBRecArmFlagElemStream uint32 = 1 << 0 // Request optional elementary stream packets (ELEM_PKT)

	// 64-byte nkn_usbrec_pkt_hdr_t constants.
	USBRecPktMagic    uint32 = 0x4352554E // "NURC" LE
	USBRecPktVersion  uint16 = 1
	USBRecPktHdrSize         = 64
	USBRecPktCRCBytes        = 36 // IEEE CRC-32 of bytes [0x00..0x23]

	// nkn_usbrec_pkt_hdr_t.flags bitmask.
	USBRecFlagWrap     uint16 = 1 << 0 // Pool 0x24 ring wrapped
	USBRecFlagClosing  uint16 = 1 << 1 // Movie stop/close sequence in progress
	USBRecFlagCardless uint16 = 1 << 2 // Card-less mode active
	USBRecFlagShutdown uint16 = 1 << 3 // z8_shutdown_requested() asserted

	// 32-byte nkn_usbrec_rec_hdr_t constants.
	USBRecRecMagic   uint32 = 0x52455255 // "URER" LE
	USBRecRecHdrSize        = 32
	USBRecRecAlign          = 64 // Record header + payload padded to 64 B alignment

	// nkn_usbrec_rec_hdr_t.rec_type values.
	USBRecTypeOpen      uint16 = 1 // OPEN: payload = filename/path; Reserved = optional path CRC-32
	USBRecTypeWriteData uint16 = 2 // WRITE_DATA: pwrite payload at FileOffset (or cursor if FlagUseCursor)
	USBRecTypeSeekPatch uint16 = 3 // SEEK / SEEK_PATCH: pwrite if DataLen>0, or seek vpos if DataLen==0
	USBRecTypeClose     uint16 = 4 // CLOSE: verify FileOffset (if >0), fsync, close, send FLUSH_ACK
	USBRecTypeElemPkt   uint16 = 5 // ELEM_PKT: raw elementary stream AU for --stdout / --pipe-ffmpeg

	// nkn_usbrec_rec_hdr_t.flags bitmask.
	USBRecRecFlagSidecar   uint16 = 1 << 0 // Sidecar file (.ZLG / .GCSV)
	USBRecRecFlagKeyframe  uint16 = 1 << 1 // IDR / keyframe marker for ELEM_PKT
	USBRecRecFlagUseCursor uint16 = 1 << 2 // WRITE_DATA writes at tracked vpos cursor

	// Ring / Pull / Timeout bounds.
	USBRecMinRingMB        uint32 = 32
	USBRecMaxRingMB        uint32 = 64
	USBRecDefaultRingMB    uint32 = 64
	USBRecDefaultPullBytes uint32 = 8 * 1024 * 1024  // 8 MiB default
	USBRecMaxPullBytes     uint32 = 16 * 1024 * 1024 // 16 MiB max (N-RAW 8.3K60)
	USBRecDefaultTimeoutMs uint32 = 100
	USBRecMaxTimeoutMs     uint32 = 100
	USBRecDefaultSSDFreeGB uint32 = 1024 // 1 TiB fallback for Gate 3 STATFS
	USBRecMaxOpenPathBytes        = 4096

	// DWC_usb31 DSTS register for live 10 Gbps vs 5 Gbps vs 480 Mbps detection.
	Z8DWC3DSTSVA uint64 = 0x1788C70C // bits[2:0] CONNECTSPD: 5=SSP(10G), 4=SS(5G), 0=HS(480M)

	// Calibrated Z 8 sustained PTP bulk-IN ceilings (MB/s; 10G anchored to live #658 601.17 MB/s).
	Z8BulkCeiling10GbpsMBs float64 = 600.0
	Z8BulkCeiling5GbpsMBs  float64 = 340.0
	Z8BulkCeilingHSMBs     float64 = 35.0
	Z8BulkCeilingFSMBs     float64 = 1.0
)

// ErrUSBRecBitrateExceeded is returned when --bitrate-check rejects a codec or
// target bitrate that exceeds the detected USB link bandwidth.
var ErrUSBRecBitrateExceeded = errors.New("usb-rec bitrate exceeds detected USB link ceiling")

// USBRecAlign64 rounds n up to the next 64-byte DMA boundary.
func USBRecAlign64(n uint64) uint64 {
	return (n + USBRecRecAlign - 1) &^ (USBRecRecAlign - 1)
}

// USBRecPktHdr is the byte-exact 64-byte nkn_usbrec_pkt_hdr_t carried at offset
// 0 of every 0x94F2 ARM / PULL / STATUS / DISARM Data-IN response.
type USBRecPktHdr struct {
	Magic         uint32    `json:"magic"`
	Version       uint16    `json:"version"`
	Flags         uint16    `json:"flags"`
	BatchStartSeq uint64    `json:"batch_start_seq"`
	PayloadBytes  uint32    `json:"payload_bytes"`
	RingFillBytes uint32    `json:"ring_fill_bytes"`
	RingCapBytes  uint32    `json:"ring_cap_bytes"`
	DroppedChunks uint32    `json:"dropped_chunks"`
	ActiveFD      uint32    `json:"active_fd"`
	HdrCRC32      uint32    `json:"hdr_crc32"`
	TimestampUS   uint64    `json:"timestamp_us"`
	Reserved      [4]uint32 `json:"reserved,omitempty"`
}

// HasWrap reports whether USBRecFlagWrap is set.
func (h USBRecPktHdr) HasWrap() bool { return h.Flags&USBRecFlagWrap != 0 }

// HasClosing reports whether USBRecFlagClosing is set.
func (h USBRecPktHdr) HasClosing() bool { return h.Flags&USBRecFlagClosing != 0 }

// HasCardless reports whether USBRecFlagCardless is set.
func (h USBRecPktHdr) HasCardless() bool { return h.Flags&USBRecFlagCardless != 0 }

// HasShutdown reports whether USBRecFlagShutdown (z8_shutdown_requested) is set.
func (h USBRecPktHdr) HasShutdown() bool { return h.Flags&USBRecFlagShutdown != 0 }

// EncodeUSBRecPktHdr serializes h to exact 64-byte little-endian wire format,
// computing the IEEE CRC-32 over bytes [0x00..0x23].
func EncodeUSBRecPktHdr(h USBRecPktHdr) []byte {
	buf := make([]byte, USBRecPktHdrSize)
	le := binary.LittleEndian
	magic := h.Magic
	if magic == 0 {
		magic = USBRecPktMagic
	}
	ver := h.Version
	if ver == 0 {
		ver = USBRecPktVersion
	}
	le.PutUint32(buf[0x00:0x04], magic)
	le.PutUint16(buf[0x04:0x06], ver)
	le.PutUint16(buf[0x06:0x08], h.Flags)
	le.PutUint64(buf[0x08:0x10], h.BatchStartSeq)
	le.PutUint32(buf[0x10:0x14], h.PayloadBytes)
	le.PutUint32(buf[0x14:0x18], h.RingFillBytes)
	le.PutUint32(buf[0x18:0x1C], h.RingCapBytes)
	le.PutUint32(buf[0x1C:0x20], h.DroppedChunks)
	le.PutUint32(buf[0x20:0x24], h.ActiveFD)
	crc := crc32.ChecksumIEEE(buf[0x00:USBRecPktCRCBytes])
	le.PutUint32(buf[0x24:0x28], crc)
	le.PutUint64(buf[0x28:0x30], h.TimestampUS)
	for i := 0; i < 4; i++ {
		off := 0x30 + i*4
		le.PutUint32(buf[off:off+4], h.Reserved[i])
	}
	return buf
}

// DecodeUSBRecPktHdr parses and CRC-validates a 64-byte nkn_usbrec_pkt_hdr_t.
func DecodeUSBRecPktHdr(raw []byte) (USBRecPktHdr, error) {
	if len(raw) < USBRecPktHdrSize {
		return USBRecPktHdr{}, fmt.Errorf("usbrec pkt hdr too short: %dB < %dB", len(raw), USBRecPktHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != USBRecPktMagic {
		return USBRecPktHdr{}, fmt.Errorf("usbrec pkt hdr bad magic 0x%08x (want 0x%08x \"NURC\")", magic, USBRecPktMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	if ver != USBRecPktVersion {
		return USBRecPktHdr{}, fmt.Errorf("usbrec pkt hdr unsupported version %d (want %d)", ver, USBRecPktVersion)
	}
	gotCRC := le.Uint32(raw[0x24:0x28])
	wantCRC := crc32.ChecksumIEEE(raw[0x00:USBRecPktCRCBytes])
	if gotCRC != wantCRC {
		return USBRecPktHdr{}, fmt.Errorf("usbrec pkt hdr CRC32 mismatch: got 0x%08x want 0x%08x", gotCRC, wantCRC)
	}
	payLen := le.Uint32(raw[0x10:0x14])
	if payLen > USBRecMaxPullBytes {
		return USBRecPktHdr{}, fmt.Errorf("usbrec pkt hdr payload_bytes %d exceeds max %d", payLen, USBRecMaxPullBytes)
	}
	hdr := USBRecPktHdr{
		Magic:         magic,
		Version:       ver,
		Flags:         le.Uint16(raw[0x06:0x08]),
		BatchStartSeq: le.Uint64(raw[0x08:0x10]),
		PayloadBytes:  payLen,
		RingFillBytes: le.Uint32(raw[0x14:0x18]),
		RingCapBytes:  le.Uint32(raw[0x18:0x1C]),
		DroppedChunks: le.Uint32(raw[0x1C:0x20]),
		ActiveFD:      le.Uint32(raw[0x20:0x24]),
		HdrCRC32:      gotCRC,
		TimestampUS:   le.Uint64(raw[0x28:0x30]),
	}
	for i := 0; i < 4; i++ {
		off := 0x30 + i*4
		hdr.Reserved[i] = le.Uint32(raw[off : off+4])
	}
	return hdr, nil
}

// EncodeUSBRecBatch encodes a 64-byte header followed immediately by payload.
func EncodeUSBRecBatch(h USBRecPktHdr, payload []byte) []byte {
	h.PayloadBytes = uint32(len(payload))
	hdrBytes := EncodeUSBRecPktHdr(h)
	out := make([]byte, USBRecPktHdrSize+len(payload))
	copy(out[:USBRecPktHdrSize], hdrBytes)
	copy(out[USBRecPktHdrSize:], payload)
	return out
}

// DecodeUSBRecBatch decodes a 0x94F2 PULL Data-IN transfer into header + payload slice.
func DecodeUSBRecBatch(raw []byte) (USBRecPktHdr, []byte, error) {
	hdr, err := DecodeUSBRecPktHdr(raw)
	if err != nil {
		return USBRecPktHdr{}, nil, err
	}
	need := uint64(USBRecPktHdrSize) + uint64(hdr.PayloadBytes)
	if uint64(len(raw)) < need {
		return USBRecPktHdr{}, nil, fmt.Errorf("usbrec batch truncated: got %dB, header expects %dB (64+%d)",
			len(raw), need, hdr.PayloadBytes)
	}
	return hdr, raw[USBRecPktHdrSize : USBRecPktHdrSize+int(hdr.PayloadBytes)], nil
}

// USBRecRecHdr is the byte-exact 32-byte nkn_usbrec_rec_hdr_t embedded at
// 64-byte aligned offsets inside the Pool 0x24 ring stream.
type USBRecRecHdr struct {
	RecMagic   uint32 `json:"rec_magic"`
	RecType    uint16 `json:"rec_type"`
	Flags      uint16 `json:"flags"`
	FD         uint32 `json:"fd"`
	DataLen    uint32 `json:"data_len"`
	FileOffset uint64 `json:"file_offset"`
	Reserved   uint64 `json:"reserved"`
}

// EncodeUSBRecRecHdr serializes a 32-byte nkn_usbrec_rec_hdr_t in LE order.
func EncodeUSBRecRecHdr(h USBRecRecHdr) []byte {
	buf := make([]byte, USBRecRecHdrSize)
	le := binary.LittleEndian
	magic := h.RecMagic
	if magic == 0 {
		magic = USBRecRecMagic
	}
	le.PutUint32(buf[0x00:0x04], magic)
	le.PutUint16(buf[0x04:0x06], h.RecType)
	le.PutUint16(buf[0x06:0x08], h.Flags)
	le.PutUint32(buf[0x08:0x0C], h.FD)
	le.PutUint32(buf[0x0C:0x10], h.DataLen)
	le.PutUint64(buf[0x10:0x18], h.FileOffset)
	le.PutUint64(buf[0x18:0x20], h.Reserved)
	return buf
}

// DecodeUSBRecRecHdr parses and validates a 32-byte nkn_usbrec_rec_hdr_t.
func DecodeUSBRecRecHdr(raw []byte) (USBRecRecHdr, error) {
	if len(raw) < USBRecRecHdrSize {
		return USBRecRecHdr{}, fmt.Errorf("usbrec rec hdr too short: %dB < %dB", len(raw), USBRecRecHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != USBRecRecMagic {
		return USBRecRecHdr{}, fmt.Errorf("usbrec rec hdr bad magic 0x%08x (want 0x%08x \"URER\")", magic, USBRecRecMagic)
	}
	recType := le.Uint16(raw[0x04:0x06])
	switch recType {
	case USBRecTypeOpen, USBRecTypeWriteData, USBRecTypeSeekPatch, USBRecTypeClose, USBRecTypeElemPkt:
	default:
		return USBRecRecHdr{}, fmt.Errorf("usbrec rec hdr unknown rec_type %d", recType)
	}
	return USBRecRecHdr{
		RecMagic:   magic,
		RecType:    recType,
		Flags:      le.Uint16(raw[0x06:0x08]),
		FD:         le.Uint32(raw[0x08:0x0C]),
		DataLen:    le.Uint32(raw[0x0C:0x10]),
		FileOffset: le.Uint64(raw[0x10:0x18]),
		Reserved:   le.Uint64(raw[0x18:0x20]),
	}, nil
}

// EncodeUSBRecRecord encodes one 32-byte record header + payload, zero-padded
// to the next 64-byte DMA alignment boundary.
func EncodeUSBRecRecord(h USBRecRecHdr, payload []byte) []byte {
	h.RecMagic = USBRecRecMagic
	h.DataLen = uint32(len(payload))
	total := int(USBRecAlign64(uint64(USBRecRecHdrSize) + uint64(len(payload))))
	out := make([]byte, total)
	copy(out[:USBRecRecHdrSize], EncodeUSBRecRecHdr(h))
	copy(out[USBRecRecHdrSize:], payload)
	return out
}

// USBRecModeName returns the canonical CLI string for a recording mode enum.
func USBRecModeName(mode uint32) string {
	switch mode {
	case USBRecModeCardTee:
		return "tee"
	case USBRecModeCardless:
		return "cardless"
	default:
		return fmt.Sprintf("mode_%d", mode)
	}
}

// ParseUSBRecMode parses "tee"|"card-tee"|"0" or "cardless"|"card-less"|"1".
func ParseUSBRecMode(s string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "tee", "card-tee", "card_tee", "0":
		return USBRecModeCardTee, nil
	case "cardless", "card-less", "card_less", "1":
		return USBRecModeCardless, nil
	default:
		return 0, fmt.Errorf("invalid usb-rec mode %q (want tee|cardless)", s)
	}
}

// ---------------- 0x94F2 Low-Level Wire Client ----------------

// USBRecClient issues zero-0xF001 0x94F2 (NKNPTP_OP_VIDSTREAM) commands.
type USBRecClient struct {
	sess transport.Session
	b    *cmds.Builder
}

// NewUSBRecClient constructs a 0x94F2 wire client bound to sess and builder b.
func NewUSBRecClient(sess transport.Session, b *cmds.Builder) *USBRecClient {
	if b == nil {
		b = &cmds.Builder{}
	}
	return &USBRecClient{sess: sess, b: b}
}

func usbRecDataInCmd(b *cmds.Builder, subcmd, p2, p3, p4, p5 uint32) cmds.Command {
	params := []uint32{subcmd, p2, p3, p4, p5}
	c := b.Raw(NKNPTPOpVidStream, params, nil)
	c.Danger = false
	c.Msg = propkey.DataToRead(NKNPTPOpVidStream, 0, params...)
	return c
}

func usbRecNoDataCmd(b *cmds.Builder, subcmd, p2, p3, p4, p5 uint32) cmds.Command {
	params := []uint32{subcmd, p2, p3, p4, p5}
	c := b.Raw(NKNPTPOpVidStream, params, nil)
	c.Danger = false
	c.Msg = propkey.NoDataPhase(NKNPTPOpVidStream, params...)
	return c
}

// Arm issues 0x94F2 ARM (subcmd 0x01) to allocate the Pool 0x24 ring and install
// FILEWP/FILESRV hooks (+ 3 card-less interlocks when mode == USBRecModeCardless).
func (c *USBRecClient) Arm(mode, ringMB, ssdFreeGB, flags uint32) (USBRecPktHdr, error) {
	if mode != USBRecModeCardTee && mode != USBRecModeCardless {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 ARM invalid mode %d (want 0=tee or 1=cardless)", mode)
	}
	if ringMB != USBRecMinRingMB && ringMB != USBRecMaxRingMB {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 ARM invalid ring_mb %d (want 32 or 64)", ringMB)
	}
	res, err := c.sess.Exec(usbRecDataInCmd(c.b, USBRecSubArm, mode, ringMB, ssdFreeGB, flags))
	if err != nil {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 ARM transport: %w", err)
	}
	if !res.OK || res.Code != ptp.RCOK {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 ARM rejected: %s", res.String())
	}
	hdr, err := DecodeUSBRecPktHdr(res.Data)
	if err != nil {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 ARM decode: %w", err)
	}
	return hdr, nil
}

// Pull issues 0x94F2 PULL (subcmd 0x02), pipelining cons_seq = ackSeq and
// returning the decoded 64-byte header plus 0..maxBytes ring payload bytes.
func (c *USBRecClient) Pull(maxBytes uint32, ackSeq uint64, timeoutMs uint32) (USBRecPktHdr, []byte, error) {
	if maxBytes == 0 || maxBytes > USBRecMaxPullBytes {
		return USBRecPktHdr{}, nil, fmt.Errorf("0x94F2 PULL max_bytes %d out of range [1..%d]", maxBytes, USBRecMaxPullBytes)
	}
	if timeoutMs == 0 {
		timeoutMs = USBRecDefaultTimeoutMs
	}
	if timeoutMs > USBRecMaxTimeoutMs {
		timeoutMs = USBRecMaxTimeoutMs
	}
	ackLo := uint32(ackSeq & 0xFFFFFFFF)
	ackHi := uint32(ackSeq >> 32)
	res, err := c.sess.Exec(usbRecDataInCmd(c.b, USBRecSubPull, maxBytes, ackLo, ackHi, timeoutMs))
	if err != nil {
		return USBRecPktHdr{}, nil, fmt.Errorf("0x94F2 PULL transport: %w", err)
	}
	if !res.OK || res.Code != ptp.RCOK {
		return USBRecPktHdr{}, nil, fmt.Errorf("0x94F2 PULL rejected: %s", res.String())
	}
	hdr, payload, err := DecodeUSBRecBatch(res.Data)
	if err != nil {
		return USBRecPktHdr{}, nil, fmt.Errorf("0x94F2 PULL decode: %w", err)
	}
	return hdr, payload, nil
}

// Status issues non-blocking 0x94F2 STATUS (subcmd 0x03).
func (c *USBRecClient) Status() (USBRecPktHdr, error) {
	res, err := c.sess.Exec(usbRecDataInCmd(c.b, USBRecSubStatus, 0, 0, 0, 0))
	if err != nil {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 STATUS transport: %w", err)
	}
	if !res.OK || res.Code != ptp.RCOK {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 STATUS rejected: %s", res.String())
	}
	hdr, err := DecodeUSBRecPktHdr(res.Data)
	if err != nil {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 STATUS decode: %w", err)
	}
	return hdr, nil
}

// FlushAck issues 0x94F2 FLUSH_ACK (subcmd 0x04, No-Data) after fsync() and
// close of closedFD to unblock camera FILESRV CLOSE cleanly.
func (c *USBRecClient) FlushAck(ackSeq uint64, closedFD uint32) error {
	ackLo := uint32(ackSeq & 0xFFFFFFFF)
	ackHi := uint32(ackSeq >> 32)
	res, err := c.sess.Exec(usbRecNoDataCmd(c.b, USBRecSubFlushAck, ackLo, ackHi, closedFD, 0))
	if err != nil {
		return fmt.Errorf("0x94F2 FLUSH_ACK(fd=%d) transport: %w", closedFD, err)
	}
	if !res.OK || res.Code != ptp.RCOK {
		return fmt.Errorf("0x94F2 FLUSH_ACK(fd=%d) rejected: %s", closedFD, res.String())
	}
	return nil
}

// Disarm issues 0x94F2 DISARM (subcmd 0x05) to atomically roll back
// PATCH_GRP_USBREC and free the Pool 0x24 ring handle.
func (c *USBRecClient) Disarm(force bool) (USBRecPktHdr, error) {
	var p2 uint32
	if force {
		p2 = 1
	}
	res, err := c.sess.Exec(usbRecDataInCmd(c.b, USBRecSubDisarm, p2, 0, 0, 0))
	if err != nil {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 DISARM transport: %w", err)
	}
	if !res.OK || res.Code != ptp.RCOK {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 DISARM rejected: %s", res.String())
	}
	hdr, err := DecodeUSBRecPktHdr(res.Data)
	if err != nil {
		return USBRecPktHdr{}, fmt.Errorf("0x94F2 DISARM decode: %w", err)
	}
	return hdr, nil
}

// ---------------- USB Link Speed & Bitrate Compatibility Check ----------------

// USBLinkSpeedInfo describes the active Z 8 USB link speed and calibrated bulk ceiling.
type USBLinkSpeedInfo struct {
	Source         string  `json:"source"` // "dwc3-dsts", "ptp-0xd10c", "override", or "unknown"
	DSTS           uint32  `json:"dsts,omitempty"`
	ConnectSpd     uint8   `json:"connect_spd"`
	PTPUSBSpeed    uint8   `json:"ptp_usb_speed,omitempty"`
	LinkGbps       float64 `json:"link_gbps"`
	Label          string  `json:"label"`
	BulkCeilingMBs float64 `json:"bulk_ceiling_mb_s"`
	SafeBudgetMBs  float64 `json:"safe_budget_mb_s"`
	Note           string  `json:"note,omitempty"`
}

// Z8VideoCodecProfile describes a Nikon Z 8 video recording format and sustained bitrate.
type Z8VideoCodecProfile struct {
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	Container   string  `json:"container"`
	SustainedMB float64 `json:"sustained_mb_s"`
	Mbps        float64 `json:"mbps"`
}

// Z8VideoCodecCatalog enumerates representative Nikon Z 8 movie formats up to N-RAW 8.3K60 High.
var Z8VideoCodecCatalog = []Z8VideoCodecProfile{
	{Slug: "h265-4k30", Name: "H.265 10-bit 4K30", Container: ".MOV", SustainedMB: 30, Mbps: 240},
	{Slug: "h265-4k60", Name: "H.265 10-bit 4K60", Container: ".MOV", SustainedMB: 50, Mbps: 400},
	{Slug: "h265-8k30", Name: "H.265 10-bit 8K30 / OpenGate 8.3K30", Container: ".MOV", SustainedMB: 65, Mbps: 520},
	{Slug: "prores-4k30", Name: "ProRes 422 HQ 4K30", Container: ".MOV", SustainedMB: 110, Mbps: 880},
	{Slug: "prores-4k60", Name: "ProRes 422 HQ 4K60", Container: ".MOV", SustainedMB: 220, Mbps: 1760},
	{Slug: "nraw-4k60", Name: "N-RAW 12-bit 4K60 High", Container: ".NEV", SustainedMB: 225, Mbps: 1800},
	{Slug: "nraw-8k30-norm", Name: "N-RAW 12-bit 8.3K30 Normal", Container: ".NEV", SustainedMB: 260, Mbps: 2080},
	{Slug: "prores-raw-4k60", Name: "ProRes RAW HQ 4.1K60", Container: ".MOV", SustainedMB: 280, Mbps: 2240},
	{Slug: "nraw-8k30-high", Name: "N-RAW 12-bit 8.3K30 High", Container: ".NEV", SustainedMB: 360, Mbps: 2880},
	{Slug: "nraw-8k60-norm", Name: "N-RAW 12-bit 8.3K60 Normal", Container: ".NEV", SustainedMB: 375, Mbps: 3000},
	{Slug: "nraw-8k60-high", Name: "N-RAW 12-bit 8.3K60 High", Container: ".NEV", SustainedMB: 520, Mbps: 4160},
}

// USBRecCodecVerdict records one codec's compatibility against the detected USB link.
type USBRecCodecVerdict struct {
	Codec       Z8VideoCodecProfile `json:"codec"`
	Status      string              `json:"status"` // "PASS", "WARN", or "FAIL"
	UtilPct     float64             `json:"util_pct"`
	HeadroomMBs float64             `json:"headroom_mb_s"`
	Note        string              `json:"note,omitempty"`
}

// USBRecBitrateReport summarizes link-speed detection and codec feasibility.
type USBRecBitrateReport struct {
	Link       USBLinkSpeedInfo     `json:"link"`
	TargetSpec string               `json:"target_spec,omitempty"`
	OK         bool                 `json:"ok"`
	Verdicts   []USBRecCodecVerdict `json:"verdicts"`
	Summary    string               `json:"summary"`
}

func makeLinkSpeedFromConnectSpd(spd uint8, source string, dsts uint32) *USBLinkSpeedInfo {
	info := &USBLinkSpeedInfo{
		Source:     source,
		DSTS:       dsts,
		ConnectSpd: spd,
	}
	switch spd {
	case 5: // DWC_usb31 SuperSpeedPlus 10 Gbps
		info.LinkGbps = 10.0
		info.Label = "USB 3.2 Gen 2 (10 Gbps SuperSpeedPlus)"
		info.BulkCeilingMBs = Z8BulkCeiling10GbpsMBs
	case 4: // DWC_usb31 SuperSpeed 5 Gbps
		info.LinkGbps = 5.0
		info.Label = "USB 3.0/3.2 Gen 1 (5 Gbps SuperSpeed)"
		info.BulkCeilingMBs = Z8BulkCeiling5GbpsMBs
	case 0: // High-Speed 480 Mbps
		info.LinkGbps = 0.48
		info.Label = "USB 2.0 (480 Mbps High-Speed)"
		info.BulkCeilingMBs = Z8BulkCeilingHSMBs
	default: // Full-Speed 12 Mbps or unknown
		info.LinkGbps = 0.012
		info.Label = fmt.Sprintf("USB Full-Speed / Unknown (CONNECTSPD=%d)", spd)
		info.BulkCeilingMBs = Z8BulkCeilingFSMBs
	}
	info.SafeBudgetMBs = roundTemp2(info.BulkCeilingMBs * 0.80)
	return info
}

// ParseUSBLinkSpeedOverride constructs a USBLinkSpeedInfo for explicit overrides
// ("10g", "5g", "hs") used in offline bitrate checks and unit tests.
func ParseUSBLinkSpeedOverride(spec string) (*USBLinkSpeedInfo, error) {
	switch strings.ToLower(strings.TrimSpace(spec)) {
	case "10g", "10gbps", "ssp", "gen2":
		return makeLinkSpeedFromConnectSpd(5, "override", 0), nil
	case "5g", "5gbps", "ss", "gen1":
		return makeLinkSpeedFromConnectSpd(4, "override", 0), nil
	case "hs", "usb2", "480m", "480mbps":
		return makeLinkSpeedFromConnectSpd(0, "override", 0), nil
	default:
		return nil, fmt.Errorf("invalid --link-speed %q (want auto|10g|5g|hs)", spec)
	}
}

// ProbeUSBLinkSpeed detects the Z 8 USB link speed strictly zero-0xF001 (never
// waking IMX609): first via DWC_usb31 DSTS (0x1788C70C) over NKNPROBE 0x94F0
// READ_MEM (MMIO32) to discriminate 10 Gbps Gen 2 vs 5 Gbps Gen 1, falling back
// to standard PTP 0x1015(0xD10C) USBSpeed on stock cameras.
func ProbeUSBLinkSpeed(sess transport.Session, b *cmds.Builder, override string) (*USBLinkSpeedInfo, error) {
	if s := strings.TrimSpace(override); s != "" && !strings.EqualFold(s, "auto") {
		return ParseUSBLinkSpeedOverride(s)
	}
	if sess == nil {
		return nil, errors.New("cannot probe live USB link speed without an open session (pass --link-speed 10g|5g|hs for offline check)")
	}
	if b == nil {
		b = &cmds.Builder{}
	}

	var ptpSpeed uint8
	if usbRes, err := sess.Exec(b.USBSpeed()); err == nil && usbRes.OK && len(usbRes.Data) > 0 {
		ptpSpeed = usbRes.Data[0]
	}

	pc := NewProbeClient(sess, b)
	if _, ok := pc.ProbeNativePTP(); ok && pc.NativePTPActive() {
		r, err := pc.NativeMemReadEx(Z8DWC3DSTSVA, 4, NKNMemFlagMMIO32)
		if err == nil && !r.Faulted && len(r.Data) >= 4 {
			dsts := binary.LittleEndian.Uint32(r.Data[:4])
			spd := uint8(dsts & 0x7)
			info := makeLinkSpeedFromConnectSpd(spd, "dwc3-dsts", dsts)
			info.PTPUSBSpeed = ptpSpeed
			return info, nil
		}
	}

	switch ptpSpeed {
	case 2:
		info := makeLinkSpeedFromConnectSpd(4, "ptp-0xd10c", 0)
		info.PTPUSBSpeed = ptpSpeed
		info.Note = "0xD10C reports USB 3.x SuperSpeed (using conservative 5 Gbps ceiling; NKNPROBE DSTS needed to confirm 10 Gbps Gen 2)"
		return info, nil
	case 1:
		info := makeLinkSpeedFromConnectSpd(0, "ptp-0xd10c", 0)
		info.PTPUSBSpeed = ptpSpeed
		return info, nil
	default:
		return &USBLinkSpeedInfo{
			Source:         "unknown",
			PTPUSBSpeed:    ptpSpeed,
			Label:          "Unknown USB speed",
			BulkCeilingMBs: Z8BulkCeilingHSMBs,
			SafeBudgetMBs:  roundTemp2(Z8BulkCeilingHSMBs * 0.80),
			Note:           "neither NKNPROBE DSTS nor PTP 0xD10C reported link speed",
		}, nil
	}
}

func evaluateOneCodec(link *USBLinkSpeedInfo, prof Z8VideoCodecProfile) USBRecCodecVerdict {
	util := 0.0
	if link.BulkCeilingMBs > 0 {
		util = roundTemp2((prof.SustainedMB / link.BulkCeilingMBs) * 100.0)
	}
	headroom := roundTemp2(link.BulkCeilingMBs - prof.SustainedMB)
	status := "PASS"
	note := "sustained headroom >= 20%"
	if prof.SustainedMB > link.BulkCeilingMBs {
		status = "FAIL"
		if link.LinkGbps < 10.0 {
			note = "exceeds link ceiling; upgrade cable/port to 10 Gbps USB 3.2 Gen 2"
		} else {
			note = "exceeds calibrated 10 Gbps bulk ceiling"
		}
	} else if prof.SustainedMB > link.SafeBudgetMBs {
		status = "WARN"
		note = "fits calibrated bulk ceiling with < 20% headroom (use 16 MiB pulls & fast NVMe)"
	}
	return USBRecCodecVerdict{
		Codec:       prof,
		Status:      status,
		UtilPct:     util,
		HeadroomMBs: headroom,
		Note:        note,
	}
}

// EvaluateUSBRecBitrate evaluates Z 8 codec profiles (or a specific codec slug
// / explicit targetMbps) against the detected USB link speed.
func EvaluateUSBRecBitrate(link *USBLinkSpeedInfo, codecSlug string, targetMbps float64) (*USBRecBitrateReport, error) {
	if link == nil {
		return nil, errors.New("nil link speed info")
	}
	if targetMbps < 0 || math.IsNaN(targetMbps) || math.IsInf(targetMbps, 0) {
		return nil, fmt.Errorf("invalid target bitrate %.2f Mbps", targetMbps)
	}
	rep := &USBRecBitrateReport{
		Link: *link,
	}
	if targetMbps > 0 {
		prof := Z8VideoCodecProfile{
			Slug:        "custom",
			Name:        fmt.Sprintf("Custom %.1f Mbps", targetMbps),
			Container:   ".MOV/.NEV",
			SustainedMB: roundTemp2(targetMbps / 8.0),
			Mbps:        roundTemp2(targetMbps),
		}
		v := evaluateOneCodec(link, prof)
		rep.TargetSpec = prof.Name
		rep.Verdicts = []USBRecCodecVerdict{v}
		rep.OK = v.Status != "FAIL"
		rep.Summary = fmt.Sprintf("%s on %s -> %s (%.1f / %.1f MB/s, %.1f%%)",
			prof.Name, link.Label, v.Status, prof.SustainedMB, link.BulkCeilingMBs, v.UtilPct)
		return rep, nil
	}

	if slug := strings.ToLower(strings.TrimSpace(codecSlug)); slug != "" {
		for _, prof := range Z8VideoCodecCatalog {
			if prof.Slug == slug {
				v := evaluateOneCodec(link, prof)
				rep.TargetSpec = prof.Slug
				rep.Verdicts = []USBRecCodecVerdict{v}
				rep.OK = v.Status != "FAIL"
				rep.Summary = fmt.Sprintf("%s on %s -> %s (%.1f / %.1f MB/s, %.1f%%)",
					prof.Name, link.Label, v.Status, prof.SustainedMB, link.BulkCeilingMBs, v.UtilPct)
				return rep, nil
			}
		}
		var slugs []string
		for _, p := range Z8VideoCodecCatalog {
			slugs = append(slugs, p.Slug)
		}
		return nil, fmt.Errorf("unknown --codec %q (available: %s)", codecSlug, strings.Join(slugs, ", "))
	}

	passCount := 0
	warnCount := 0
	failCount := 0
	for _, prof := range Z8VideoCodecCatalog {
		v := evaluateOneCodec(link, prof)
		switch v.Status {
		case "PASS":
			passCount++
		case "WARN":
			warnCount++
		default:
			failCount++
		}
		rep.Verdicts = append(rep.Verdicts, v)
	}
	// Full-matrix check passes as long as the link is SuperSpeed (>= 5 Gbps).
	rep.OK = link.LinkGbps >= 5.0
	rep.Summary = fmt.Sprintf("%s (ceiling %.0f MB/s): %d PASS, %d WARN, %d FAIL of %d Z 8 codecs",
		link.Label, link.BulkCeilingMBs, passCount, warnCount, failCount, len(rep.Verdicts))
	return rep, nil
}

// ---------------- Filename Sanitizer & Stream Reconstructor ----------------

// SanitizeUSBRecFilename strips camera drive/directory prefixes and rejects
// traversal/control characters, returning a safe basename inside the output dir.
func SanitizeUSBRecFilename(raw string) (string, error) {
	cleaned := strings.TrimRight(raw, "\x00")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return "", errors.New("empty OPEN filename")
	}
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	// Strip DOS/RTOS drive prefixes like "A:" or "P:".
	if len(cleaned) >= 2 && cleaned[1] == ':' {
		cleaned = cleaned[2:]
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal rejected in OPEN filename %q", raw)
		}
	}
	base := path.Base(cleaned)
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "/\\:") {
		return "", fmt.Errorf("unsafe OPEN filename %q", raw)
	}
	for i := 0; i < len(base); i++ {
		if base[i] < 0x20 || base[i] == 0x7f {
			return "", fmt.Errorf("control byte in OPEN filename %q", raw)
		}
	}
	return base, nil
}

// USBRecFileSummary describes one file written by the Host-SSD reconstructor.
type USBRecFileSummary struct {
	FD           uint32 `json:"fd"`
	CameraPath   string `json:"camera_path"`
	LocalPath    string `json:"local_path"`
	IsSidecar    bool   `json:"is_sidecar,omitempty"`
	BytesWritten uint64 `json:"bytes_written"`
	FinalSize    uint64 `json:"final_size"`
	ExpectedSize uint64 `json:"expected_size,omitempty"`
	WriteOps     uint64 `json:"write_ops"`
	SeekPatches  uint64 `json:"seek_patches"`
	Synced       bool   `json:"synced"`
	Closed       bool   `json:"closed"`
	FlushAcked   bool   `json:"flush_acked"`
	SHA256       string `json:"sha256,omitempty"`
}

type usbRecOpenFile struct {
	fd           uint32
	cameraPath   string
	localPath    string
	isSidecar    bool
	file         *os.File
	vpos         uint64
	maxSize      uint64
	bytesWritten uint64
	writeOps     uint64
	seekPatches  uint64
}

type usbRecParseState uint8

const (
	parseStateHdr usbRecParseState = iota
	parseStatePayload
	parseStatePad
)

// USBRecReconstructor incrementally parses 64-byte aligned 32-byte record
// streams (even across arbitrary PULL / ring-wrap boundaries), writes
// random-access .MOV/.MP4/.NEV + .ZLG/.GCSV files with moov seek-patching and
// crash-safe fsync(), and routes ELEM_PKT payloads to ElemWriter.
type USBRecReconstructor struct {
	outDir        string
	elemWriter    io.Writer
	pipeContainer bool
	directIO      bool
	computeSHA256 bool
	onOpen        func(fd uint32)
	onClose       func(fd uint32, sum *USBRecFileSummary)

	state      usbRecParseState
	hdrBuf     [USBRecRecHdrSize]byte
	hdrHave    int
	curHdr     USBRecRecHdr
	remPayload uint64
	remPad     uint64
	curOff     uint64
	openBuf    []byte

	openFiles     map[uint32]*usbRecOpenFile
	closedFiles   []USBRecFileSummary
	recordsParsed uint64
	elemPackets   uint64
	elemBytes     uint64
	elemKeyframes uint64
}

// NewUSBRecReconstructor creates a stream reconstructor writing container files
// to outDir (may be empty for pure elementary streaming) and ELEM_PKT packets
// to elemWriter (may be nil for pure file recording).
func NewUSBRecReconstructor(
	outDir string,
	elemWriter io.Writer,
	pipeContainer bool,
	directIO bool,
	computeSHA256 bool,
	onClose func(fd uint32, sum *USBRecFileSummary),
) *USBRecReconstructor {
	return &USBRecReconstructor{
		outDir:        outDir,
		elemWriter:    elemWriter,
		pipeContainer: pipeContainer,
		directIO:      directIO,
		computeSHA256: computeSHA256,
		onClose:       onClose,
		state:         parseStateHdr,
		openFiles:     make(map[uint32]*usbRecOpenFile),
	}
}

// Feed consumes one PULL payload slice (which may contain zero, one, many, or
// partial records split across ring wraps).
func (r *USBRecReconstructor) Feed(data []byte) error {
	pos := 0
	for pos < len(data) {
		switch r.state {
		case parseStateHdr:
			need := USBRecRecHdrSize - r.hdrHave
			take := len(data) - pos
			if take > need {
				take = need
			}
			copy(r.hdrBuf[r.hdrHave:r.hdrHave+take], data[pos:pos+take])
			r.hdrHave += take
			pos += take
			if r.hdrHave < USBRecRecHdrSize {
				continue
			}
			r.hdrHave = 0
			hdr, err := DecodeUSBRecRecHdr(r.hdrBuf[:])
			if err != nil {
				return err
			}
			r.curHdr = hdr
			r.recordsParsed++
			totalAligned := USBRecAlign64(uint64(USBRecRecHdrSize) + uint64(hdr.DataLen))
			r.remPayload = uint64(hdr.DataLen)
			r.remPad = totalAligned - (uint64(USBRecRecHdrSize) + uint64(hdr.DataLen))

			if err := r.beginRecord(hdr); err != nil {
				return err
			}
			if r.remPayload > 0 {
				r.state = parseStatePayload
			} else {
				if err := r.finishRecord(); err != nil {
					return err
				}
				if r.remPad > 0 {
					r.state = parseStatePad
				} else {
					r.state = parseStateHdr
				}
			}

		case parseStatePayload:
			avail := uint64(len(data) - pos)
			take := r.remPayload
			if avail < take {
				take = avail
			}
			chunk := data[pos : pos+int(take)]
			pos += int(take)
			r.remPayload -= take

			if err := r.feedPayload(chunk); err != nil {
				return err
			}
			if r.remPayload == 0 {
				if err := r.finishRecord(); err != nil {
					return err
				}
				if r.remPad > 0 {
					r.state = parseStatePad
				} else {
					r.state = parseStateHdr
				}
			}

		case parseStatePad:
			avail := uint64(len(data) - pos)
			skip := r.remPad
			if avail < skip {
				skip = avail
			}
			pos += int(skip)
			r.remPad -= skip
			if r.remPad == 0 {
				r.state = parseStateHdr
			}
		}
	}
	return nil
}

func (r *USBRecReconstructor) beginRecord(hdr USBRecRecHdr) error {
	switch hdr.RecType {
	case USBRecTypeOpen:
		if hdr.DataLen == 0 || hdr.DataLen > USBRecMaxOpenPathBytes {
			return fmt.Errorf("OPEN(fd=%d) invalid filename length %d", hdr.FD, hdr.DataLen)
		}
		if _, exists := r.openFiles[hdr.FD]; exists {
			return fmt.Errorf("OPEN(fd=%d) duplicate open file descriptor", hdr.FD)
		}
		r.openBuf = r.openBuf[:0]
		return nil

	case USBRecTypeWriteData:
		of, ok := r.openFiles[hdr.FD]
		if !ok {
			return fmt.Errorf("WRITE_DATA(fd=%d) on unopened descriptor", hdr.FD)
		}
		if hdr.Flags&USBRecRecFlagUseCursor != 0 {
			r.curOff = of.vpos
		} else {
			r.curOff = hdr.FileOffset
		}
		of.writeOps++
		return nil

	case USBRecTypeSeekPatch:
		of, ok := r.openFiles[hdr.FD]
		if !ok {
			return fmt.Errorf("SEEK_PATCH(fd=%d) on unopened descriptor", hdr.FD)
		}
		r.curOff = hdr.FileOffset
		of.vpos = hdr.FileOffset
		of.seekPatches++
		return nil

	case USBRecTypeClose:
		if _, ok := r.openFiles[hdr.FD]; !ok {
			return fmt.Errorf("CLOSE(fd=%d) on unopened descriptor", hdr.FD)
		}
		return nil

	case USBRecTypeElemPkt:
		r.elemPackets++
		if hdr.Flags&USBRecRecFlagKeyframe != 0 {
			r.elemKeyframes++
		}
		return nil

	default:
		return fmt.Errorf("unsupported record type %d", hdr.RecType)
	}
}

func (r *USBRecReconstructor) feedPayload(chunk []byte) error {
	switch r.curHdr.RecType {
	case USBRecTypeOpen:
		r.openBuf = append(r.openBuf, chunk...)
		return nil

	case USBRecTypeWriteData, USBRecTypeSeekPatch:
		of := r.openFiles[r.curHdr.FD]
		if of == nil {
			return fmt.Errorf("fd=%d missing during payload write", r.curHdr.FD)
		}
		if of.file != nil {
			n, err := of.file.WriteAt(chunk, int64(r.curOff))
			if err != nil {
				return fmt.Errorf("pwrite %s @ %d: %w", of.localPath, r.curOff, err)
			}
			if n != len(chunk) {
				return fmt.Errorf("short pwrite %s @ %d: %d/%d", of.localPath, r.curOff, n, len(chunk))
			}
		}
		r.curOff += uint64(len(chunk))
		of.vpos = r.curOff
		if r.curOff > of.maxSize {
			of.maxSize = r.curOff
		}
		of.bytesWritten += uint64(len(chunk))
		if r.curHdr.RecType == USBRecTypeWriteData && r.pipeContainer && r.elemWriter != nil && !of.isSidecar {
			if _, err := r.elemWriter.Write(chunk); err != nil {
				return fmt.Errorf("container proxy pipe write: %w", err)
			}
		}
		return nil

	case USBRecTypeElemPkt:
		r.elemBytes += uint64(len(chunk))
		if r.elemWriter != nil {
			if _, err := r.elemWriter.Write(chunk); err != nil {
				return fmt.Errorf("elementary stream write: %w", err)
			}
		}
		return nil

	case USBRecTypeClose:
		// CLOSE normally has DataLen == 0; ignore any trailing payload gracefully.
		return nil
	}
	return nil
}

func (r *USBRecReconstructor) finishRecord() error {
	switch r.curHdr.RecType {
	case USBRecTypeOpen:
		if r.curHdr.Reserved != 0 {
			got := crc32.ChecksumIEEE(r.openBuf)
			want := uint32(r.curHdr.Reserved)
			if got != want {
				return fmt.Errorf("OPEN(fd=%d) path CRC32 mismatch: got 0x%08x want 0x%08x", r.curHdr.FD, got, want)
			}
		}
		rawPath := strings.TrimRight(string(r.openBuf), "\x00")
		base, err := SanitizeUSBRecFilename(rawPath)
		if err != nil {
			return fmt.Errorf("OPEN(fd=%d): %w", r.curHdr.FD, err)
		}
		of := &usbRecOpenFile{
			fd:         r.curHdr.FD,
			cameraPath: rawPath,
			isSidecar:  r.curHdr.Flags&USBRecRecFlagSidecar != 0,
		}
		if r.outDir != "" {
			if err := os.MkdirAll(r.outDir, 0o755); err != nil {
				return fmt.Errorf("mkdir %s: %w", r.outDir, err)
			}
			localPath := filepath.Join(r.outDir, base)
			f, err := os.OpenFile(localPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
			if err != nil {
				return fmt.Errorf("open %s: %w", localPath, err)
			}
			if r.directIO {
				_ = enableDirectFileIO(f)
			}
			of.localPath = localPath
			of.file = f
		}
		r.openFiles[r.curHdr.FD] = of
		if r.onOpen != nil {
			r.onOpen(r.curHdr.FD)
		}
		return nil

	case USBRecTypeClose:
		of := r.openFiles[r.curHdr.FD]
		delete(r.openFiles, r.curHdr.FD)
		sum, err := r.finalizeFile(of, r.curHdr.FileOffset, true)
		r.closedFiles = append(r.closedFiles, sum)
		if err != nil {
			return err
		}
		if r.onClose != nil {
			r.onClose(r.curHdr.FD, &r.closedFiles[len(r.closedFiles)-1])
		}
		return nil
	}
	return nil
}

func (r *USBRecReconstructor) finalizeFile(of *usbRecOpenFile, expectedSize uint64, strictSize bool) (USBRecFileSummary, error) {
	sum := USBRecFileSummary{
		FD:           of.fd,
		CameraPath:   of.cameraPath,
		LocalPath:    of.localPath,
		IsSidecar:    of.isSidecar,
		BytesWritten: of.bytesWritten,
		FinalSize:    of.maxSize,
		ExpectedSize: expectedSize,
		WriteOps:     of.writeOps,
		SeekPatches:  of.seekPatches,
	}
	var firstErr error
	if of.file != nil {
		if st, err := of.file.Stat(); err == nil {
			sum.FinalSize = uint64(st.Size())
		}
		if err := of.file.Sync(); err != nil {
			firstErr = fmt.Errorf("fsync %s: %w", of.localPath, err)
		} else {
			sum.Synced = true
		}
		if err := of.file.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("close %s: %w", of.localPath, err)
		} else {
			sum.Closed = true
		}
		of.file = nil
		if r.computeSHA256 && firstErr == nil && of.localPath != "" {
			if digest, err := sha256FileHex(of.localPath); err == nil {
				sum.SHA256 = digest
			}
		}
	} else {
		sum.Synced = true
		sum.Closed = true
	}
	if strictSize && expectedSize > 0 && sum.FinalSize != expectedSize && firstErr == nil {
		firstErr = fmt.Errorf("CLOSE(fd=%d, %s) final size mismatch: got %dB want %dB",
			of.fd, of.localPath, sum.FinalSize, expectedSize)
	}
	return sum, firstErr
}

func sha256FileHex(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CloseAll fsyncs and closes any still-open files (used on SIGINT, error, or
// camera shutdown to guarantee crash-safe persistence of partial recordings).
func (r *USBRecReconstructor) CloseAll() error {
	if len(r.openFiles) == 0 {
		return nil
	}
	fds := make([]uint32, 0, len(r.openFiles))
	for fd := range r.openFiles {
		fds = append(fds, fd)
	}
	sort.Slice(fds, func(i, j int) bool { return fds[i] < fds[j] })
	var firstErr error
	for _, fd := range fds {
		of := r.openFiles[fd]
		delete(r.openFiles, fd)
		sum, err := r.finalizeFile(of, 0, false)
		r.closedFiles = append(r.closedFiles, sum)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// OpenFileCount returns the number of currently open file descriptors.
func (r *USBRecReconstructor) OpenFileCount() int { return len(r.openFiles) }

// ClosedFiles returns a copy of all closed/finalized file summaries.
func (r *USBRecReconstructor) ClosedFiles() []USBRecFileSummary {
	out := make([]USBRecFileSummary, len(r.closedFiles))
	copy(out, r.closedFiles)
	return out
}

// MarkFlushAcked marks the most recent closed summary for fd as flush-acknowledged.
func (r *USBRecReconstructor) MarkFlushAcked(fd uint32) {
	for i := len(r.closedFiles) - 1; i >= 0; i-- {
		if r.closedFiles[i].FD == fd {
			r.closedFiles[i].FlushAcked = true
			return
		}
	}
}

// ---------------- High-Level Async Recording Pipeline ----------------

// USBRecOptions configures a full RunUSBRec recording/streaming session.
type USBRecOptions struct {
	OutDir          string        // Destination dir for .MOV/.MP4/.NEV + sidecars
	Mode            uint32        // USBRecModeCardTee (0) or USBRecModeCardless (1)
	RingMB          uint32        // 32 or 64 (default 64)
	PullBytes       uint32        // 1..16 MiB per PULL (default 8 MiB)
	PullTimeoutMs   uint32        // <= 100 ms (default 100)
	SSDFreeGB       uint32        // 0 = auto statfs on OutDir (fallback 1024 GiB)
	ElemStream      bool          // Set USBRecArmFlagElemStream in ARM P5
	ElemWriter      io.Writer     // Optional sink for ELEM_PKT (--stdout / --pipe-ffmpeg)
	PipeContainer   bool          // Optional: also tee non-sidecar WRITE_DATA to ElemWriter
	DirectIO        bool          // Hint F_NOCACHE on macOS
	ComputeSHA256   bool          // Compute SHA-256 of closed files
	Duration        time.Duration // 0 = run until ctx cancel, StopOnClose, or camera shutdown
	StopOnClose     bool          // Stop cleanly once >=1 file closed, 0 open, and ring idle
	MaxFiles        int           // Stop after N closed movie (non-sidecar) files (0 = unlimited)
	IdlePollBackoff time.Duration // Backoff after 0-byte idle PULL (default 5ms)

	// Preflight & Thermal / USB-Prio safety
	SkipAppMode       bool          // Skip 0x9435(1)/(0) if explicitly requested
	KeepAwake         bool          // Opt out of WithUSBPrioPreserve cool restore
	ForceCoolOnExit   bool          // Force Transfer Priority on exit even if started in Shooting
	MaxTempC          float64       // Thermal ceiling before Shooting wakeup (default 58.0 C)
	ForceThermal      bool          // Unsafe override for thermal ceiling
	PrioVerifyTimeout time.Duration // Optional tight timeout for tests
	PrioPollInterval  time.Duration // Optional tight poll interval for tests

	// Optional Bitrate Check gate
	BitrateCheck      bool    // Check link speed & codec headroom before arming
	LinkSpeedOverride string  // "auto"|"10g"|"5g"|"hs"
	CodecProfile      string  // Optional Z 8 codec slug
	TargetMbps        float64 // Optional explicit bitrate target in Mbps
	IgnoreBitrateErr  bool    // Warn instead of aborting on bitrate failure

	Progress io.Writer // Always stderr when stdout is used for --stdout or --json
}

// USBRecPreflightResult records what Shooting-Priority and 0x9435 preflight did.
type USBRecPreflightResult struct {
	InitialMode     string `json:"initial_mode,omitempty"`
	WokeShooting    bool   `json:"woke_shooting"`
	WakeMethod      string `json:"wake_method,omitempty"`
	AppModeEnabled  bool   `json:"app_mode_enabled"`
	AppModeRestored bool   `json:"app_mode_restored"`
}

// USBRecResult summarizes a completed or interrupted RunUSBRec session.
type USBRecResult struct {
	StartedAt        string                  `json:"started_at"`
	Mode             string                  `json:"mode"`
	OutDir           string                  `json:"out_dir,omitempty"`
	RingMB           uint32                  `json:"ring_mb"`
	PullBytes        uint32                  `json:"pull_bytes"`
	SSDFreeGB        uint32                  `json:"ssd_free_gb"`
	StopReason       string                  `json:"stop_reason"`
	ElapsedSec       float64                 `json:"elapsed_sec"`
	Preflight        USBRecPreflightResult   `json:"preflight"`
	BitrateReport    *USBRecBitrateReport    `json:"bitrate_report,omitempty"`
	PrioPreserve     *USBPrioPreserveOutcome `json:"prio_preserve,omitempty"`
	Armed            bool                    `json:"armed"`
	Disarmed         bool                    `json:"disarmed"`
	CameraShutdown   bool                    `json:"camera_shutdown,omitempty"`
	BatchesPulled    uint64                  `json:"batches_pulled"`
	IdlePolls        uint64                  `json:"idle_polls"`
	PayloadBytes     uint64                  `json:"payload_bytes"`
	ThroughputMBs    float64                 `json:"throughput_mb_s"`
	RecordsParsed    uint64                  `json:"records_parsed"`
	ElemPackets      uint64                  `json:"elem_packets,omitempty"`
	ElemBytes        uint64                  `json:"elem_bytes,omitempty"`
	ElemKeyframes    uint64                  `json:"elem_keyframes,omitempty"`
	FlushAcksSent    uint64                  `json:"flush_acks_sent"`
	MaxRingFillBytes uint32                  `json:"max_ring_fill_bytes"`
	RingCapBytes     uint32                  `json:"ring_cap_bytes"`
	DroppedChunks    uint32                  `json:"dropped_chunks"`
	Files            []USBRecFileSummary     `json:"files,omitempty"`
	FinalStatus      *USBRecPktHdr           `json:"final_status,omitempty"`
}

type usbRecWorkItem struct {
	hdr        USBRecPktHdr
	payload    []byte
	poolBuf    []byte
	batchEnd   uint64
	isShutdown bool
}

type usbRecFlushReq struct {
	ackSeq uint64
	fd     uint32
}

// RunUSBRec executes the full Target B2 Host-SSD 0x94F2 recording pipeline:
//  1. Captures initial Transfer Priority state via mandatory WithUSBPrioPreserve
//     so cameras parked cool always return to cool Transfer Priority on exit/SIGINT.
//  2. Enforces Shooting-Priority wakeup (thermal-gated at 58 C), optional
//     link-speed --bitrate-check, and 0x9435(1) Application Mode (defer 0x9435(0)).
//  3. Issues 0x94F2 ARM (defer guaranteed DISARM), runs the double-buffered
//     async PULL + NVMe random-access writer / elementary stream pipeline,
//     fsyncs & sends FLUSH_ACK on every CLOSE, and cleans up gracefully on
//     SIGINT, Duration expiry, StopOnClose, or camera SHUTDOWN flag.
func RunUSBRec(ctx context.Context, sess transport.Session, b *cmds.Builder, opts USBRecOptions) (*USBRecResult, error) {
	if sess == nil {
		return nil, errors.New("usb-rec requires an open PTP session")
	}
	if b == nil {
		b = &cmds.Builder{}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if opts.Mode != USBRecModeCardTee && opts.Mode != USBRecModeCardless {
		return nil, fmt.Errorf("invalid usb-rec mode %d (want 0=tee or 1=cardless)", opts.Mode)
	}
	ringMB := opts.RingMB
	if ringMB == 0 {
		ringMB = USBRecDefaultRingMB
	}
	if ringMB != USBRecMinRingMB && ringMB != USBRecMaxRingMB {
		return nil, fmt.Errorf("invalid ring_mb %d (want 32 or 64)", ringMB)
	}
	pullBytes := opts.PullBytes
	if pullBytes == 0 {
		pullBytes = USBRecDefaultPullBytes
	}
	if pullBytes > USBRecMaxPullBytes {
		return nil, fmt.Errorf("pull_bytes %d exceeds max %d (16 MiB)", pullBytes, USBRecMaxPullBytes)
	}
	timeoutMs := opts.PullTimeoutMs
	if timeoutMs == 0 {
		timeoutMs = USBRecDefaultTimeoutMs
	}
	if timeoutMs > USBRecMaxTimeoutMs {
		timeoutMs = USBRecMaxTimeoutMs
	}
	if opts.OutDir == "" && opts.ElemWriter == nil {
		return nil, errors.New("usb-rec requires --out <dir> and/or elementary output (--stdout / --pipe-ffmpeg)")
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("create output directory %s: %w", opts.OutDir, err)
		}
	}
	ssdFreeGB := opts.SSDFreeGB
	if ssdFreeGB == 0 {
		if gb, ok := detectDirFreeGB(opts.OutDir); ok && gb > 0 {
			ssdFreeGB = gb
		} else {
			ssdFreeGB = USBRecDefaultSSDFreeGB
		}
	}
	idleBackoff := opts.IdlePollBackoff
	if idleBackoff <= 0 {
		idleBackoff = 5 * time.Millisecond
	}

	t0 := time.Now()
	res := &USBRecResult{
		StartedAt:  t0.UTC().Format(time.RFC3339),
		Mode:       USBRecModeName(opts.Mode),
		OutDir:     opts.OutDir,
		RingMB:     ringMB,
		PullBytes:  pullBytes,
		SSDFreeGB:  ssdFreeGB,
		StopReason: "error",
	}

	prioOpts := USBPrioPreserveOptions{
		KeepAwake:     opts.KeepAwake,
		VerifyTimeout: opts.PrioVerifyTimeout,
		PollInterval:  opts.PrioPollInterval,
		Progress:      opts.Progress,
	}

	// Mandatory WithUSBPrioPreserve wraps the entire preflight + recording + disarm
	// lifecycle so a camera parked cool in Transfer Priority ALWAYS returns to
	// cool Transfer Priority on normal completion, error, or SIGINT.
	prioOut, runErr := WithUSBPrioPreserve(sess, b, prioOpts, func() error {
		// 1. Preflight A — Shooting Priority (thermal-gated before waking IMX609).
		st, stErr := ReadUSBPrioStatus(sess, b, false)
		if stErr == nil && st != nil {
			res.Preflight.InitialMode = st.Mode
			if st.NativePTP && st.Mode != "shooting" {
				if opts.Progress != nil {
					fmt.Fprintf(opts.Progress, "[usb-rec] camera in %q mode; waking Shooting Priority (max_temp=%.1f C)...\n",
						st.Mode, effectiveMaxTemp(opts.MaxTempC))
				}
				wakeRes, wErr := SetUSBPrioShooting(sess, b, USBPrioOptions{
					MaxTempC:              opts.MaxTempC,
					ForceThermal:          opts.ForceThermal,
					VerifyTimeout:         opts.PrioVerifyTimeout,
					PollInterval:          opts.PrioPollInterval,
					AllowLiveViewFallback: true,
					SkipThermalMaint:      true,
					Progress:              opts.Progress,
				})
				if wErr != nil {
					return fmt.Errorf("preflight Shooting Priority failed: %w", wErr)
				}
				res.Preflight.WokeShooting = true
				if wakeRes != nil {
					res.Preflight.WakeMethod = wakeRes.Method
				}
			}
		}

		// 2. Preflight B — USB Link Speed & Bitrate Check.
		if opts.BitrateCheck || opts.CodecProfile != "" || opts.TargetMbps > 0 {
			link, lerr := ProbeUSBLinkSpeed(sess, b, opts.LinkSpeedOverride)
			if lerr != nil {
				return fmt.Errorf("preflight link-speed check failed: %w", lerr)
			}
			rep, rerr := EvaluateUSBRecBitrate(link, opts.CodecProfile, opts.TargetMbps)
			if rerr != nil {
				return fmt.Errorf("preflight bitrate check failed: %w", rerr)
			}
			res.BitrateReport = rep
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[usb-rec] bitrate-check: %s\n", rep.Summary)
			}
			if !rep.OK && !opts.IgnoreBitrateErr {
				return fmt.Errorf("%w: %s", ErrUSBRecBitrateExceeded, rep.Summary)
			}
		}

		// 3. Preflight C — 0x9435(1) Application Mode (paired with defer 0x9435(0)).
		if !opts.SkipAppMode {
			ar, aerr := sess.Exec(ptpNoDataCmd(b, OpChangeAppMode, 1))
			if aerr != nil {
				return fmt.Errorf("preflight 0x9435(1) ApplicationMode transport: %w", aerr)
			}
			if !ar.OK {
				return fmt.Errorf("preflight 0x9435(1) ApplicationMode rejected: %s", ar.String())
			}
			res.Preflight.AppModeEnabled = true
			defer func() {
				if cr, cerr := sess.Exec(ptpNoDataCmd(b, OpChangeAppMode, 0)); cerr == nil && cr.OK {
					res.Preflight.AppModeRestored = true
				}
			}()
		}

		// 4. Arm 0x94F2 (paired with guaranteed defer DISARM).
		cli := NewUSBRecClient(sess, b)
		var armFlags uint32
		if opts.ElemStream || opts.ElemWriter != nil {
			armFlags |= USBRecArmFlagElemStream
		}
		armHdr, err := cli.Arm(opts.Mode, ringMB, ssdFreeGB, armFlags)
		if err != nil {
			return err
		}
		res.Armed = true
		res.RingCapBytes = armHdr.RingCapBytes
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[usb-rec] armed mode=%s ring=%d MiB cap=%d B free=%d GiB\n",
				res.Mode, ringMB, armHdr.RingCapBytes, ssdFreeGB)
		}

		forceDisarm := false
		defer func() {
			dhdr, derr := cli.Disarm(forceDisarm)
			if derr == nil {
				res.Disarmed = true
				res.FinalStatus = &dhdr
				if dhdr.DroppedChunks > res.DroppedChunks {
					res.DroppedChunks = dhdr.DroppedChunks
				}
			} else if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[usb-rec] warning: 0x94F2 DISARM failed: %v\n", derr)
			}
		}()

		// 5. Double-buffered async PULL + NVMe/Elementary Stream Pipeline.
		// Goroutine 1 (this goroutine) is the sole caller of sess.Exec (PULL +
		// FLUSH_ACK), eliminating any concurrent transport races.
		// Goroutine 2 is the sole owner of recon until writerDone closes,
		// eliminating all cross-goroutine data races on openFiles/closedFiles.
		var curBatchEndMu sync.Mutex
		var writerAckSeq uint64
		flushCh := make(chan usbRecFlushReq, 16)
		var stateMu sync.Mutex
		inFlight := 0
		openCount := 0
		closedTotal := 0
		closedMovieFiles := 0
		var ackedFDs []uint32

		recon := NewUSBRecReconstructor(
			opts.OutDir,
			opts.ElemWriter,
			opts.PipeContainer,
			opts.DirectIO,
			opts.ComputeSHA256,
			func(fd uint32, sum *USBRecFileSummary) {
				curBatchEndMu.Lock()
				seq := writerAckSeq
				curBatchEndMu.Unlock()
				stateMu.Lock()
				if openCount > 0 {
					openCount--
				}
				closedTotal++
				if !sum.IsSidecar {
					closedMovieFiles++
				}
				stateMu.Unlock()
				flushCh <- usbRecFlushReq{ackSeq: seq, fd: fd}
			},
		)
		recon.onOpen = func(_ uint32) {
			stateMu.Lock()
			openCount++
			stateMu.Unlock()
		}

		bufPool := &sync.Pool{
			New: func() any {
				return make([]byte, 0, int(pullBytes))
			},
		}

		workCh := make(chan usbRecWorkItem, 2)
		writerErrCh := make(chan error, 1)
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			for item := range workCh {
				curBatchEndMu.Lock()
				writerAckSeq = item.batchEnd
				curBatchEndMu.Unlock()
				err := recon.Feed(item.payload)
				if item.poolBuf != nil {
					bufPool.Put(item.poolBuf[:0])
				}
				stateMu.Lock()
				inFlight--
				stateMu.Unlock()
				if err != nil {
					writerErrCh <- err
					// Drain remaining queued buffers cleanly so puller never deadlocks.
					for rem := range workCh {
						if rem.poolBuf != nil {
							bufPool.Put(rem.poolBuf[:0])
						}
						stateMu.Lock()
						inFlight--
						stateMu.Unlock()
					}
					return
				}
			}
		}()

		handleFlushAck := func(req usbRecFlushReq) error {
			if err := cli.FlushAck(req.ackSeq, req.fd); err != nil {
				return err
			}
			res.FlushAcksSent++
			ackedFDs = append(ackedFDs, req.fd)
			return nil
		}

		drainFlushAcks := func() error {
			for {
				select {
				case req := <-flushCh:
					if err := handleFlushAck(req); err != nil {
						return err
					}
				default:
					return nil
				}
			}
		}

		// Ensure writer goroutine + local files always sync & close before DISARM,
		// pumping flushCh continuously until writerDone closes (zero deadlock risk).
		workClosed := false
		closePipeline := func() error {
			if !workClosed {
				close(workCh)
				workClosed = true
			}
			var flushErr error
			for waiting := true; waiting; {
				select {
				case req := <-flushCh:
					if err := handleFlushAck(req); err != nil && flushErr == nil {
						flushErr = err
					}
				case <-writerDone:
					waiting = false
				}
			}
			if err := drainFlushAcks(); err != nil && flushErr == nil {
				flushErr = err
			}
			closeErr := recon.CloseAll()
			for _, fd := range ackedFDs {
				recon.MarkFlushAcked(fd)
			}
			res.RecordsParsed = recon.recordsParsed
			res.ElemPackets = recon.elemPackets
			res.ElemBytes = recon.elemBytes
			res.ElemKeyframes = recon.elemKeyframes
			res.Files = recon.ClosedFiles()
			if flushErr != nil {
				return flushErr
			}
			return closeErr
		}

		var deadline time.Time
		if opts.Duration > 0 {
			deadline = time.Now().Add(opts.Duration)
		}

		ackSeq := armHdr.BatchStartSeq
		var loopErr error
		stopReason := ""

		for {
			// Check writer error or pending FLUSH_ACKs first.
			select {
			case werr := <-writerErrCh:
				loopErr = werr
				forceDisarm = true
				stopReason = "writer-error"
			default:
			}
			if loopErr != nil {
				break
			}
			if ferr := drainFlushAcks(); ferr != nil {
				loopErr = ferr
				stopReason = "flush-ack-error"
				break
			}

			// Check termination triggers (SIGINT/ctx cancel, duration, max-files).
			if ctx.Err() != nil {
				stopReason = "cancelled"
				break
			}
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				stopReason = "duration-complete"
				break
			}
			if opts.MaxFiles > 0 {
				stateMu.Lock()
				doneMovies := closedMovieFiles
				curOpen := openCount
				curInFlight := inFlight
				stateMu.Unlock()
				if doneMovies >= opts.MaxFiles && curOpen == 0 && curInFlight == 0 {
					stopReason = "max-files-complete"
					break
				}
			}

			hdr, pay, perr := cli.Pull(pullBytes, ackSeq, timeoutMs)
			if perr != nil {
				loopErr = perr
				forceDisarm = true
				stopReason = "pull-error"
				break
			}
			res.BatchesPulled++
			if hdr.RingFillBytes > res.MaxRingFillBytes {
				res.MaxRingFillBytes = hdr.RingFillBytes
			}
			if hdr.RingCapBytes > 0 {
				res.RingCapBytes = hdr.RingCapBytes
			}
			if hdr.DroppedChunks > res.DroppedChunks {
				res.DroppedChunks = hdr.DroppedChunks
			}

			if len(pay) > 0 {
				if hdr.BatchStartSeq != ackSeq {
					loopErr = fmt.Errorf("0x94F2 PULL sequence gap: got batch_start_seq=%d want %d", hdr.BatchStartSeq, ackSeq)
					forceDisarm = true
					stopReason = "seq-mismatch"
					break
				}
				nextSeq := hdr.BatchStartSeq + uint64(len(pay))
				res.PayloadBytes += uint64(len(pay))

				// Copy into pooled buffer so the transport's read buffer is detached
				// before launching the next PULL in parallel.
				pbuf := bufPool.Get().([]byte)
				if cap(pbuf) < len(pay) {
					pbuf = make([]byte, len(pay))
				} else {
					pbuf = pbuf[:len(pay)]
				}
				copy(pbuf, pay)

				item := usbRecWorkItem{
					hdr:        hdr,
					payload:    pbuf,
					poolBuf:    pbuf,
					batchEnd:   nextSeq,
					isShutdown: hdr.HasShutdown(),
				}
				stateMu.Lock()
				inFlight++
				stateMu.Unlock()
				enqueued := false
				for !enqueued && loopErr == nil {
					select {
					case req := <-flushCh:
						if ferr := handleFlushAck(req); ferr != nil {
							stateMu.Lock()
							inFlight--
							stateMu.Unlock()
							bufPool.Put(pbuf[:0])
							loopErr = ferr
							stopReason = "flush-ack-error"
						}
					case werr := <-writerErrCh:
						stateMu.Lock()
						inFlight--
						stateMu.Unlock()
						bufPool.Put(pbuf[:0])
						loopErr = werr
						forceDisarm = true
						stopReason = "writer-error"
					case workCh <- item:
						enqueued = true
					}
				}
				if loopErr != nil {
					break
				}
				ackSeq = nextSeq
			} else {
				res.IdlePolls++
			}

			if hdr.HasShutdown() {
				res.CameraShutdown = true
				stopReason = "camera-shutdown"
				break
			}

			if len(pay) == 0 {
				// Drain any FLUSH_ACKs emitted while we were pulling.
				if ferr := drainFlushAcks(); ferr != nil {
					loopErr = ferr
					stopReason = "flush-ack-error"
					break
				}
				if opts.StopOnClose && hdr.RingFillBytes == 0 {
					stateMu.Lock()
					doneTotal := closedTotal
					curOpen := openCount
					curInFlight := inFlight
					stateMu.Unlock()
					if curInFlight == 0 && (doneTotal > 0 || hdr.HasClosing()) && curOpen == 0 {
						stopReason = "recording-closed"
						break
					}
				}
				// Wait briefly on idle polls without spinning CPU, waking early on SIGINT.
				if idleBackoff > 0 {
					timer := time.NewTimer(idleBackoff)
					select {
					case <-ctx.Done():
						timer.Stop()
						stopReason = "cancelled"
					case werr := <-writerErrCh:
						timer.Stop()
						loopErr = werr
						forceDisarm = true
						stopReason = "writer-error"
					case req := <-flushCh:
						timer.Stop()
						if err := handleFlushAck(req); err != nil {
							loopErr = err
							stopReason = "flush-ack-error"
						}
					case <-timer.C:
					}
					if stopReason != "" || loopErr != nil {
						break
					}
				}
			}
		}

		// Close writer goroutine, flush pending FLUSH_ACKs, fsync any partial open files.
		if pipeErr := closePipeline(); pipeErr != nil && loopErr == nil {
			loopErr = pipeErr
		}
		// Check if writer reported an error while draining final batches.
		select {
		case werr := <-writerErrCh:
			if loopErr == nil {
				loopErr = werr
				forceDisarm = true
				if stopReason == "" {
					stopReason = "writer-error"
				}
			}
		default:
		}

		if stopReason != "" {
			res.StopReason = stopReason
		} else if loopErr == nil {
			res.StopReason = "complete"
		}
		return loopErr
	})

	res.PrioPreserve = prioOut
	// Optional --cool-on-exit when camera started in Shooting mode.
	if opts.ForceCoolOnExit && !opts.KeepAwake && !res.CameraShutdown && (prioOut == nil || !prioOut.Restored) {
		if tRes, tErr := SetUSBPrioTransfer(sess, b, USBPrioOptions{
			VerifyTimeout:    opts.PrioVerifyTimeout,
			PollInterval:     opts.PrioPollInterval,
			SkipThermalMaint: true,
			Progress:         opts.Progress,
		}); tErr == nil && tRes != nil {
			if res.PrioPreserve == nil {
				res.PrioPreserve = &USBPrioPreserveOutcome{}
			}
			res.PrioPreserve.RestoreAttempt = true
			res.PrioPreserve.Restored = true
			res.PrioPreserve.RestoreMethod = tRes.Method
		}
	}

	res.ElapsedSec = roundTemp2(time.Since(t0).Seconds())
	if res.ElapsedSec > 0 && res.PayloadBytes > 0 {
		res.ThroughputMBs = roundTemp2((float64(res.PayloadBytes) / (1024.0 * 1024.0)) / res.ElapsedSec)
	}
	return res, runErr
}

func effectiveMaxTemp(v float64) float64 {
	if v <= 0 {
		return DefaultUSBMaxTempC
	}
	return v
}
