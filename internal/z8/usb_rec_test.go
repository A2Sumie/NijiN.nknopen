// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// mockUSBRecSession simulates Nikon Z 8 v3.12 with NKNPROBE (0x94F0),
// Transfer/Shooting Priority (0xF001/0xF033/0xF002/0xF094), 0x9435 AppMode,
// DWC_usb31 DSTS (0x1788C70C), PTP 0xD10C USBSpeed, and 0x94F2 Host-SSD stream.
type mockUSBRecSession struct {
	prio *mockUSBPrioSession

	dsts         uint32
	ptpUSBSpeed  uint8
	appModeCalls []uint32
	appModeState uint32

	armed        bool
	armMode      uint32
	armRingMB    uint32
	armSSDFreeGB uint32
	armFlags     uint32

	disarmCalls []uint32 // force values
	flushAcks   []struct {
		seq uint64
		fd  uint32
	}
	pullAckSeqs []uint64

	// Stream bytes to feed across PULL calls using chunkPlan byte splits.
	streamBytes []byte
	chunkPlan   []int
	streamPos   int
	chunkIdx    int
	wrapOnBatch int // 1-based batch index to set USBRecFlagWrap
	shutdownAt  int // 1-based batch index to set USBRecFlagShutdown (0=never)
	closingAt   int // 1-based batch index to set USBRecFlagClosing (0=auto when stream drained)
	pullCount   int
	dropped     uint32
	activeFD    uint32
	onPullHook  func(pullNum int)
}

func newMockUSBRecSession(startMode string, dsts uint32) *mockUSBRecSession {
	prio := newMockUSBPrioSession(true)
	prio.wakeOnF002Close = true
	if startMode == "transfer" {
		prio.sysMode = Z8SysModeCoolIdle
		prio.appSubState = Z8AppSubTransfer
	} else {
		prio.sysMode = Z8SysModeShooting
		prio.appSubState = Z8AppSubLiveView
	}
	return &mockUSBRecSession{
		prio:        prio,
		dsts:        dsts,
		ptpUSBSpeed: 2,
		activeFD:    0x70000001,
	}
}

func (m *mockUSBRecSession) Close() error { return nil }

func (m *mockUSBRecSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case ptp.OCGetDevicePropValue:
		if len(c.Wire.Params) > 0 && c.Wire.Params[0] == ptp.PropUSBSpeed {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte{m.ptpUSBSpeed}}, nil
		}
		return m.prio.Exec(c)

	case NKNPTPOpIn:
		if m.prio.nativePTP && len(c.Wire.Params) >= 4 && c.Wire.Params[0] == NKNPTPInReadMem {
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			if va == Z8DWC3DSTSVA {
				out := make([]byte, 4)
				binary.LittleEndian.PutUint32(out, m.dsts)
				return transport.Result{OK: true, Code: ptp.RCOK, Data: out, Params: []uint32{4, 0, 0, 0}}, nil
			}
		}
		return m.prio.Exec(c)

	case OpChangeAppMode:
		var v uint32
		if len(c.Wire.Params) > 0 {
			v = c.Wire.Params[0]
		}
		m.appModeCalls = append(m.appModeCalls, v)
		m.appModeState = v
		return transport.Result{OK: true, Code: ptp.RCOK}, nil

	case NKNPTPOpVidStream:
		if len(c.Wire.Params) < 5 {
			return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
		}
		sub := c.Wire.Params[0]
		switch sub {
		case USBRecSubArm:
			m.armed = true
			m.armMode = c.Wire.Params[1]
			m.armRingMB = c.Wire.Params[2]
			m.armSSDFreeGB = c.Wire.Params[3]
			m.armFlags = c.Wire.Params[4]
			var fl uint16
			if m.armMode == USBRecModeCardless {
				fl |= USBRecFlagCardless
			}
			hdr := EncodeUSBRecPktHdr(USBRecPktHdr{
				Flags:         fl,
				BatchStartSeq: 0,
				RingFillBytes: uint32(len(m.streamBytes) - m.streamPos),
				RingCapBytes:  m.armRingMB * 1024 * 1024,
				DroppedChunks: m.dropped,
				ActiveFD:      m.activeFD,
				TimestampUS:   1000000,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: hdr}, nil

		case USBRecSubPull:
			if !m.armed {
				return transport.Result{OK: false, Code: ptp.RCNikonInvalidStatus}, nil
			}
			m.pullCount++
			maxBytes := int(c.Wire.Params[1])
			ackSeq := uint64(c.Wire.Params[2]) | (uint64(c.Wire.Params[3]) << 32)
			m.pullAckSeqs = append(m.pullAckSeqs, ackSeq)
			if m.onPullHook != nil {
				m.onPullHook(m.pullCount)
			}

			rem := len(m.streamBytes) - m.streamPos
			take := 0
			if rem > 0 {
				if m.chunkIdx < len(m.chunkPlan) {
					take = m.chunkPlan[m.chunkIdx]
					m.chunkIdx++
				} else {
					take = rem
				}
				if take > rem {
					take = rem
				}
				if take > maxBytes {
					take = maxBytes
				}
			}
			startSeq := uint64(m.streamPos)
			var pay []byte
			if take > 0 {
				pay = m.streamBytes[m.streamPos : m.streamPos+take]
				m.streamPos += take
			}
			var fl uint16
			if m.armMode == USBRecModeCardless {
				fl |= USBRecFlagCardless
			}
			if m.wrapOnBatch > 0 && m.pullCount == m.wrapOnBatch {
				fl |= USBRecFlagWrap
			}
			if m.shutdownAt > 0 && m.pullCount >= m.shutdownAt {
				fl |= USBRecFlagShutdown
			}
			if (m.closingAt > 0 && m.pullCount >= m.closingAt) || (m.closingAt == 0 && m.streamPos >= len(m.streamBytes)) {
				fl |= USBRecFlagClosing
			}
			batch := EncodeUSBRecBatch(USBRecPktHdr{
				Flags:         fl,
				BatchStartSeq: startSeq,
				RingFillBytes: uint32(len(m.streamBytes) - m.streamPos),
				RingCapBytes:  m.armRingMB * 1024 * 1024,
				DroppedChunks: m.dropped,
				ActiveFD:      m.activeFD,
				TimestampUS:   1000000 + uint64(m.pullCount)*5000,
			}, pay)
			return transport.Result{OK: true, Code: ptp.RCOK, Data: batch}, nil

		case USBRecSubStatus:
			var fl uint16
			if m.armMode == USBRecModeCardless {
				fl |= USBRecFlagCardless
			}
			hdr := EncodeUSBRecPktHdr(USBRecPktHdr{
				Flags:         fl,
				BatchStartSeq: uint64(m.streamPos),
				RingFillBytes: uint32(len(m.streamBytes) - m.streamPos),
				RingCapBytes:  64 * 1024 * 1024,
				DroppedChunks: m.dropped,
				ActiveFD:      m.activeFD,
				TimestampUS:   1234567,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: hdr}, nil

		case USBRecSubFlushAck:
			ackSeq := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			closedFD := c.Wire.Params[3]
			m.flushAcks = append(m.flushAcks, struct {
				seq uint64
				fd  uint32
			}{seq: ackSeq, fd: closedFD})
			return transport.Result{OK: true, Code: ptp.RCOK}, nil

		case USBRecSubDisarm:
			force := c.Wire.Params[1]
			m.disarmCalls = append(m.disarmCalls, force)
			m.armed = false
			hdr := EncodeUSBRecPktHdr(USBRecPktHdr{
				BatchStartSeq: uint64(m.streamPos),
				RingFillBytes: 0,
				RingCapBytes:  m.armRingMB * 1024 * 1024,
				DroppedChunks: m.dropped,
				ActiveFD:      0,
				TimestampUS:   9999999,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: hdr}, nil
		}
	}
	return m.prio.Exec(c)
}

// buildSyntheticMovStream constructs a byte-exact test stream containing:
//   - DSC_0042.MOV (ISO BMFF ftyp + 64-bit mdat header patched via SEEK_PATCH +
//     mdat payload + moov atom with mvhd duration patched via bare SEEK + cursor WRITE_DATA)
//   - Interleaved sidecar DSC_0042.GCSV
//   - Interleaved ELEM_PKT H.265 Annex-B NAL units (1 keyframe + 2 delta frames)
func buildSyntheticMovStream() (wireStream []byte, wantMOV []byte, wantGCSV []byte, wantElem []byte) {
	// 1. Construct expected MOV layout:
	// [0..24)    ftyp atom (24 B)
	// [24..40)   mdat header: u32(1) + "mdat" + u64(mdatTotalSize) (16 B; initially written with placeholder size=0!)
	// [40..40+N) mdat payload (72 KiB deterministic pattern)
	// [40+N..)   moov atom (64 B: "moov" + "mvhd" with duration patched at moov+20 via bare SEEK + cursor WRITE)
	ftyp := make([]byte, 24)
	binary.BigEndian.PutUint32(ftyp[0:4], 24)
	copy(ftyp[4:8], "ftyp")
	copy(ftyp[8:12], "qt  ")
	binary.BigEndian.PutUint32(ftyp[12:16], 0x20050300)
	copy(ftyp[16:20], "qt  ")
	copy(ftyp[20:24], "nkn8")

	mdatPayload := make([]byte, 72*1024)
	for i := range mdatPayload {
		mdatPayload[i] = byte((i*31 + 17) & 0xFF)
	}
	mdatHeaderInit := make([]byte, 16)
	binary.BigEndian.PutUint32(mdatHeaderInit[0:4], 1) // 64-bit largesize sentinel
	copy(mdatHeaderInit[4:8], "mdat")
	// Bytes [8..16] left 0 initially; patched at offset 32 via SEEK_PATCH on stop!

	mdatTotalSize := uint64(len(mdatHeaderInit) + len(mdatPayload))
	mdatSizePatch := make([]byte, 8)
	binary.BigEndian.PutUint64(mdatSizePatch, mdatTotalSize)

	moovInit := make([]byte, 64)
	binary.BigEndian.PutUint32(moovInit[0:4], uint32(len(moovInit)))
	copy(moovInit[4:8], "moov")
	copy(moovInit[8:12], "mvhd")
	copy(moovInit[12:20], "Z8_TEST_")
	// [20..24) duration placeholder 0x00000000 -> cursor-patched to 0x00000960 (2400 ticks).
	copy(moovInit[24:32], "OPEN_GAT")
	for i := 32; i < len(moovInit); i++ {
		moovInit[i] = byte(0xA0 + (i - 32))
	}
	durPatch := []byte{0x00, 0x00, 0x09, 0x60}

	// Expected final MOV bytes.
	wantMOV = make([]byte, 0, len(ftyp)+len(mdatHeaderInit)+len(mdatPayload)+len(moovInit))
	wantMOV = append(wantMOV, ftyp...)
	mdatHeaderFinal := append([]byte(nil), mdatHeaderInit...)
	copy(mdatHeaderFinal[8:16], mdatSizePatch)
	wantMOV = append(wantMOV, mdatHeaderFinal...)
	wantMOV = append(wantMOV, mdatPayload...)
	moovFinal := append([]byte(nil), moovInit...)
	copy(moovFinal[20:24], durPatch)
	wantMOV = append(wantMOV, moovFinal...)

	wantGCSV = []byte("GYROFLOW IMU LOG\nversion,1.3\nid,NIKON_Z8_USBREC\nt,gx,gy,gz\n0.000,0.01,-0.02,0.00\n")

	elem1 := []byte{0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAA, 0xBB, 0xCC, 0xDD} // HEVC IDR keyframe
	elem2 := []byte{0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x11, 0x22, 0x33}       // HEVC TRAIL_R
	elem3 := []byte{0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x44, 0x55, 0x66, 0x77, 0x88}
	wantElem = append(append(append([]byte(nil), elem1...), elem2...), elem3...)

	var buf bytes.Buffer
	movFD := uint32(0x70000001)
	gcsvFD := uint32(0x70000002)

	movPath := []byte("A:\\DCIM\\100NCZ_8\\DSC_0042.MOV\x00")
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:  USBRecTypeOpen,
		FD:       movFD,
		Reserved: uint64(crc32.ChecksumIEEE(movPath)),
	}, movPath))

	// Initial ftyp + placeholder mdat header at offset 0.
	initHdr := append(append([]byte(nil), ftyp...), mdatHeaderInit...)
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeWriteData,
		FD:         movFD,
		FileOffset: 0,
	}, initHdr))

	// First elementary keyframe + first half of mdat payload.
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeElemPkt,
		Flags:      USBRecRecFlagKeyframe,
		FD:         movFD,
		FileOffset: 0,
		Reserved:   0x43564548, // "HEVC"
	}, elem1))
	half := len(mdatPayload) / 2
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeWriteData,
		FD:         movFD,
		FileOffset: uint64(len(initHdr)),
	}, mdatPayload[:half]))

	// Interleaved sidecar .GCSV open/write/close while .MOV is still open!
	gcsvPath := []byte("A:\\DCIM\\100NCZ_8\\DSC_0042.GCSV")
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:  USBRecTypeOpen,
		Flags:    USBRecRecFlagSidecar,
		FD:       gcsvFD,
		Reserved: uint64(crc32.ChecksumIEEE(gcsvPath)),
	}, gcsvPath))
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeWriteData,
		Flags:      USBRecRecFlagSidecar,
		FD:         gcsvFD,
		FileOffset: 0,
	}, wantGCSV))
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeClose,
		Flags:      USBRecRecFlagSidecar,
		FD:         gcsvFD,
		FileOffset: uint64(len(wantGCSV)),
	}, nil))

	// Second elementary packet + second half of mdat payload.
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeElemPkt,
		FD:         movFD,
		FileOffset: 16667,
	}, elem2))
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeWriteData,
		FD:         movFD,
		FileOffset: uint64(len(initHdr) + half),
	}, mdatPayload[half:]))

	// Third elementary packet + trailing moov atom.
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeElemPkt,
		FD:         movFD,
		FileOffset: 33333,
	}, elem3))
	moovOff := uint64(len(initHdr) + len(mdatPayload))
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeWriteData,
		FD:         movFD,
		FileOffset: moovOff,
	}, moovInit))

	// Close-time SEEK_PATCH #1: inline pwrite 64-bit mdat size at offset 32.
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeSeekPatch,
		FD:         movFD,
		FileOffset: 32,
	}, mdatSizePatch))

	// Close-time SEEK_PATCH #2: bare SEEK (DataLen=0) + cursor WRITE_DATA patching moov+20.
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeSeekPatch,
		FD:         movFD,
		FileOffset: moovOff + 20,
	}, nil))
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType: USBRecTypeWriteData,
		Flags:   USBRecRecFlagUseCursor,
		FD:      movFD,
	}, durPatch))

	// Final CLOSE with exact expected size.
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{
		RecType:    USBRecTypeClose,
		FD:         movFD,
		FileOffset: uint64(len(wantMOV)),
	}, nil))

	return buf.Bytes(), wantMOV, wantGCSV, wantElem
}

func TestUSBRecWireCodecExactOffsetsAndNegativeRejections(t *testing.T) {
	// 0x94F2 must NOT be in Nikon's 0x94FD/FE/FF maintenance family.
	if ptp.IsMemoryFamily(NKNPTPOpVidStream) {
		t.Fatal("0x94F2 must not belong to dual-layer maintenance memory family")
	}
	b := &cmds.Builder{}
	if cmds.NeedsMaint(usbRecDataInCmd(b, USBRecSubStatus, 0, 0, 0, 0)) {
		t.Fatal("0x94F2 must not require 0xF001 Maintenance Mode")
	}

	// Verify exact 64-byte nkn_usbrec_pkt_hdr_t field offsets.
	in := USBRecPktHdr{
		Flags:         USBRecFlagWrap | USBRecFlagCardless,
		BatchStartSeq: 0x0102030405060708,
		PayloadBytes:  4096,
		RingFillBytes: 123456,
		RingCapBytes:  64 * 1024 * 1024,
		DroppedChunks: 2,
		ActiveFD:      0x70000001,
		TimestampUS:   0x1122334455667788,
		Reserved:      [4]uint32{0x11, 0x22, 0x33, 0x44},
	}
	raw := EncodeUSBRecPktHdr(in)
	if len(raw) != USBRecPktHdrSize {
		t.Fatalf("pkt hdr len=%d want 64", len(raw))
	}
	if string(raw[0x00:0x04]) != "NURC" {
		t.Fatalf("magic bytes=%q want NURC", string(raw[0x00:0x04]))
	}
	if binary.LittleEndian.Uint16(raw[0x04:0x06]) != 1 {
		t.Fatalf("version mismatch")
	}
	if binary.LittleEndian.Uint64(raw[0x08:0x10]) != in.BatchStartSeq {
		t.Fatalf("batch_start_seq offset mismatch")
	}
	if binary.LittleEndian.Uint32(raw[0x24:0x28]) != crc32.ChecksumIEEE(raw[0x00:0x24]) {
		t.Fatalf("hdr_crc32 mismatch")
	}
	if binary.LittleEndian.Uint64(raw[0x28:0x30]) != in.TimestampUS {
		t.Fatalf("timestamp_us offset mismatch")
	}
	dec, err := DecodeUSBRecPktHdr(raw)
	if err != nil {
		t.Fatalf("DecodeUSBRecPktHdr: %v", err)
	}
	if !dec.HasWrap() || !dec.HasCardless() || dec.HasClosing() || dec.HasShutdown() ||
		dec.BatchStartSeq != in.BatchStartSeq || dec.ActiveFD != in.ActiveFD || dec.Reserved != in.Reserved {
		t.Fatalf("decoded pkt hdr mismatch: %+v", dec)
	}

	// Negative header checks: short, bad magic, bad version, corrupted CRC, > 16 MiB payload.
	if _, err := DecodeUSBRecPktHdr(raw[:63]); err == nil {
		t.Fatal("expected error for short pkt hdr")
	}
	badCRC := append([]byte(nil), raw...)
	badCRC[0x10] ^= 0x01
	if _, err := DecodeUSBRecPktHdr(badCRC); err == nil {
		t.Fatal("expected CRC mismatch error")
	}
	badMagic := append([]byte(nil), raw...)
	badMagic[0] = 'X'
	if _, err := DecodeUSBRecPktHdr(badMagic); err == nil {
		t.Fatal("expected bad magic error")
	}
	badVer := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(badVer[0x04:0x06], 2)
	binary.LittleEndian.PutUint32(badVer[0x24:0x28], crc32.ChecksumIEEE(badVer[:0x24]))
	if _, err := DecodeUSBRecPktHdr(badVer); err == nil {
		t.Fatal("expected bad version error")
	}
	tooBig := EncodeUSBRecPktHdr(USBRecPktHdr{PayloadBytes: USBRecMaxPullBytes + 1})
	if _, err := DecodeUSBRecPktHdr(tooBig); err == nil {
		t.Fatal("expected >16MiB payload rejection")
	}
	if _, _, err := DecodeUSBRecBatch(raw); err == nil {
		t.Fatal("expected truncated batch rejection when payload_bytes=4096 but len=64")
	}

	// Verify exact 32-byte record header + 64-byte alignment across edge payload lengths.
	for _, tc := range []struct {
		payLen int
		want   int
	}{
		{0, 64},
		{1, 64},
		{31, 64},
		{32, 64},
		{33, 128},
		{64, 128},
		{96, 128},
		{97, 192},
	} {
		rec := EncodeUSBRecRecord(USBRecRecHdr{
			RecType:    USBRecTypeWriteData,
			Flags:      USBRecRecFlagSidecar,
			FD:         0x70000003,
			FileOffset: 0x1000,
			Reserved:   0xCAFE,
		}, bytes.Repeat([]byte{0x5A}, tc.payLen))
		if len(rec) != tc.want {
			t.Fatalf("payLen=%d encoded len=%d want %d", tc.payLen, len(rec), tc.want)
		}
		if string(rec[0x00:0x04]) != "URER" {
			t.Fatalf("rec magic bytes=%q want URER", string(rec[0x00:0x04]))
		}
		rh, err := DecodeUSBRecRecHdr(rec[:USBRecRecHdrSize])
		if err != nil {
			t.Fatalf("DecodeUSBRecRecHdr(payLen=%d): %v", tc.payLen, err)
		}
		if rh.DataLen != uint32(tc.payLen) || rh.FD != 0x70000003 || rh.FileOffset != 0x1000 || rh.Reserved != 0xCAFE {
			t.Fatalf("rec hdr round-trip mismatch: %+v", rh)
		}
	}
	badRec := EncodeUSBRecRecHdr(USBRecRecHdr{RecType: 99})
	if _, err := DecodeUSBRecRecHdr(badRec); err == nil {
		t.Fatal("expected unknown rec_type rejection")
	}
}

func TestSanitizeUSBRecFilename(t *testing.T) {
	if got, err := SanitizeUSBRecFilename("A:\\DCIM\\100NCZ_8\\DSC_0001.MOV\x00\x00"); err != nil || got != "DSC_0001.MOV" {
		t.Fatalf("got (%q, %v), want DSC_0001.MOV", got, err)
	}
	if got, err := SanitizeUSBRecFilename("P:/SIDECAR/DSC_0001.GCSV"); err != nil || got != "DSC_0001.GCSV" {
		t.Fatalf("got (%q, %v), want DSC_0001.GCSV", got, err)
	}
	for _, bad := range []string{"", "   ", ".", "..", "../../etc/passwd", "A:\\..\\evil.mov", "bad\x01name.mov"} {
		if got, err := SanitizeUSBRecFilename(bad); err == nil {
			t.Fatalf("expected rejection for %q, got %q", bad, got)
		}
	}
}

func TestUSBRecProbeLinkSpeedAndBitrateCheck(t *testing.T) {
	b := &cmds.Builder{}

	// 1. Live DWC_usb31 DSTS=0x00822665 (CONNECTSPD=5 -> 10 Gbps Gen 2) strictly zero-0xF001.
	m10 := newMockUSBRecSession("transfer", 0x00822665)
	link10, err := ProbeUSBLinkSpeed(m10, b, "auto")
	if err != nil {
		t.Fatalf("ProbeUSBLinkSpeed(10G): %v", err)
	}
	if m10.prio.f001Calls != 0 || m10.prio.f002Calls != 0 {
		t.Fatalf("ProbeUSBLinkSpeed must be zero-0xF001, got f001=%d", m10.prio.f001Calls)
	}
	if link10.Source != "dwc3-dsts" || link10.LinkGbps != 10.0 || link10.BulkCeilingMBs != 600.0 {
		t.Fatalf("unexpected 10G link info: %+v", link10)
	}
	rep10, err := EvaluateUSBRecBitrate(link10, "nraw-8k60-high", 0)
	if err != nil || !rep10.OK || rep10.Verdicts[0].Status != "WARN" {
		t.Fatalf("expected 10G nraw-8k60-high WARN/OK, got err=%v rep=%+v", err, rep10)
	}

	// 2. 5 Gbps Gen 1 (CONNECTSPD=4): prores-4k60 PASS, nraw-8k30-high FAIL!
	m5 := newMockUSBRecSession("transfer", 0x00822664)
	link5, err := ProbeUSBLinkSpeed(m5, b, "auto")
	if err != nil || link5.LinkGbps != 5.0 || link5.BulkCeilingMBs != 340.0 {
		t.Fatalf("unexpected 5G link info: err=%v %+v", err, link5)
	}
	if repOK, err := EvaluateUSBRecBitrate(link5, "prores-4k60", 0); err != nil || !repOK.OK || repOK.Verdicts[0].Status != "PASS" {
		t.Fatalf("expected 5G prores-4k60 PASS, got err=%v %+v", err, repOK)
	}
	if repFail, err := EvaluateUSBRecBitrate(link5, "nraw-8k30-high", 0); err != nil || repFail.OK || repFail.Verdicts[0].Status != "FAIL" {
		t.Fatalf("expected 5G nraw-8k30-high FAIL, got err=%v %+v", err, repFail)
	}

	// 3. Stock fallback (no NKNPROBE, PTP 0xD10C = 1 USB 2.0 HS).
	mHS := newMockUSBRecSession("shooting", 0)
	mHS.prio.nativePTP = false
	mHS.ptpUSBSpeed = 1
	linkHS, err := ProbeUSBLinkSpeed(mHS, b, "auto")
	if err != nil || linkHS.Source != "ptp-0xd10c" || linkHS.LinkGbps != 0.48 {
		t.Fatalf("unexpected HS fallback info: err=%v %+v", err, linkHS)
	}
	if repHS, err := EvaluateUSBRecBitrate(linkHS, "", 0); err != nil || repHS.OK {
		t.Fatalf("expected full matrix on HS link to report OK=false, got err=%v %+v", err, repHS)
	}
}

func TestRunUSBRecE2ESeekPatchedMovSidecarElemAndAutoCoolRestore(t *testing.T) {
	wireStream, wantMOV, wantGCSV, wantElem := buildSyntheticMovStream()

	// Start parked in cool Transfer Priority on 10 Gbps USB 3.2 Gen 2!
	m := newMockUSBRecSession("transfer", 0x00822665)
	m.streamBytes = wireStream
	// Deliberately split across non-64-byte awkward boundaries to stress cross-batch
	// header, payload, and alignment padding parsing across a simulated ring wrap!
	m.chunkPlan = []int{17, 53, 4099, 13337, 25001, 19999, len(wireStream)}
	m.wrapOnBatch = 4

	outDir := t.TempDir()
	var elemBuf bytes.Buffer
	res, err := RunUSBRec(context.Background(), m, &cmds.Builder{}, USBRecOptions{
		OutDir:            outDir,
		Mode:              USBRecModeCardless,
		RingMB:            64,
		PullBytes:         64 * 1024,
		PullTimeoutMs:     50,
		ElemStream:        true,
		ElemWriter:        &elemBuf,
		DirectIO:          true,
		ComputeSHA256:     true,
		StopOnClose:       true,
		IdlePollBackoff:   2 * time.Millisecond,
		BitrateCheck:      true,
		CodecProfile:      "prores-4k60",
		PrioVerifyTimeout: time.Second,
		PrioPollInterval:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunUSBRec E2E failed: %v", err)
	}

	// 1. Preflight + ARM + FLUSH_ACK + DISARM + 0x9435(0) + WithUSBPrioPreserve restore.
	if !res.Preflight.WokeShooting || !res.Preflight.AppModeEnabled || !res.Preflight.AppModeRestored {
		t.Fatalf("unexpected preflight state: %+v", res.Preflight)
	}
	if len(m.appModeCalls) != 2 || m.appModeCalls[0] != 1 || m.appModeCalls[1] != 0 {
		t.Fatalf("expected 0x9435 [1, 0], got %v", m.appModeCalls)
	}
	if !res.Armed || !res.Disarmed || res.Mode != "cardless" || m.armMode != USBRecModeCardless || m.armRingMB != 64 {
		t.Fatalf("unexpected arm/disarm state: res=%+v armMode=%d ring=%d", res, m.armMode, m.armRingMB)
	}
	if m.armFlags&USBRecArmFlagElemStream == 0 {
		t.Fatalf("expected USBRecArmFlagElemStream set on ARM P5, got 0x%x", m.armFlags)
	}
	if len(m.disarmCalls) != 1 || m.disarmCalls[0] != 0 {
		t.Fatalf("expected 1 graceful DISARM(0), got %v", m.disarmCalls)
	}
	if res.FlushAcksSent != 2 || len(m.flushAcks) != 2 {
		t.Fatalf("expected 2 FLUSH_ACKs (GCSV + MOV), got res=%d mock=%v", res.FlushAcksSent, m.flushAcks)
	}
	// Verify mandatory WithUSBPrioPreserve returned camera to cool Transfer Priority!
	if res.PrioPreserve == nil || !res.PrioPreserve.StartedInCool || !res.PrioPreserve.Restored {
		t.Fatalf("expected WithUSBPrioPreserve restore, got %+v", res.PrioPreserve)
	}
	if m.prio.sysMode != Z8SysModeCoolIdle || m.prio.appSubState != Z8AppSubTransfer {
		t.Fatalf("camera not restored to cool Transfer Priority: sys=%d sub=%d", m.prio.sysMode, m.prio.appSubState)
	}

	// 2. Verify pipelined ack_seq advanced monotonically across PULL calls.
	for i := 1; i < len(m.pullAckSeqs); i++ {
		if m.pullAckSeqs[i] < m.pullAckSeqs[i-1] {
			t.Fatalf("non-monotonic PULL ack_seq: %v", m.pullAckSeqs)
		}
	}
	if m.pullAckSeqs[len(m.pullAckSeqs)-1] != uint64(len(wireStream)) {
		t.Fatalf("final PULL ack_seq=%d want %d", m.pullAckSeqs[len(m.pullAckSeqs)-1], len(wireStream))
	}

	// 3. Verify byte-exact seek-patched .MOV on disk + SHA-256!
	movPath := filepath.Join(outDir, "DSC_0042.MOV")
	gotMOV, err := os.ReadFile(movPath)
	if err != nil {
		t.Fatalf("read MOV: %v", err)
	}
	if !bytes.Equal(gotMOV, wantMOV) {
		t.Fatalf("reconstructed DSC_0042.MOV mismatch: got %dB want %dB", len(gotMOV), len(wantMOV))
	}
	wantSum := sha256.Sum256(wantMOV)
	wantHex := hex.EncodeToString(wantSum[:])
	foundMOV := false
	for _, f := range res.Files {
		if filepath.Base(f.LocalPath) == "DSC_0042.MOV" {
			foundMOV = true
			if !f.Synced || !f.Closed || !f.FlushAcked || f.SeekPatches != 2 || f.SHA256 != wantHex {
				t.Fatalf("unexpected MOV file summary: %+v", f)
			}
		}
	}
	if !foundMOV {
		t.Fatalf("DSC_0042.MOV missing from summary: %+v", res.Files)
	}

	// 4. Verify byte-exact sidecar .GCSV on disk!
	gotGCSV, err := os.ReadFile(filepath.Join(outDir, "DSC_0042.GCSV"))
	if err != nil || !bytes.Equal(gotGCSV, wantGCSV) {
		t.Fatalf("sidecar GCSV mismatch: err=%v got=%q", err, string(gotGCSV))
	}

	// 5. Verify byte-exact elementary stream output (zero container contamination)!
	if !bytes.Equal(elemBuf.Bytes(), wantElem) {
		t.Fatalf("elementary stream mismatch: got %x want %x", elemBuf.Bytes(), wantElem)
	}
	if res.ElemPackets != 3 || res.ElemKeyframes != 1 || res.ElemBytes != uint64(len(wantElem)) {
		t.Fatalf("unexpected elem stats: pkts=%d kf=%d bytes=%d", res.ElemPackets, res.ElemKeyframes, res.ElemBytes)
	}
}

func TestRunUSBRecSIGINTCancelCleanDisarmAndCoolRestore(t *testing.T) {
	// Simulate partial .NEV recording interrupted mid-stream by SIGINT/ctx cancel.
	var buf bytes.Buffer
	nevFD := uint32(0x70000010)
	nevPath := []byte("A:\\DCIM\\100NCZ_8\\DSC_0099.NEV")
	chunk := bytes.Repeat([]byte{0x4E, 0x52, 0x41, 0x57}, 1024) // 4 KiB
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeOpen, FD: nevFD}, nevPath))
	buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeWriteData, FD: nevFD, FileOffset: 0}, chunk))

	m := newMockUSBRecSession("transfer", 0x00822665)
	m.streamBytes = buf.Bytes()
	m.closingAt = 9999 // never closes on its own; stays active until SIGINT

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.onPullHook = func(pullNum int) {
		if pullNum == 2 {
			cancel() // Simulate SIGINT right after partial chunk is pulled!
		}
	}

	outDir := t.TempDir()
	res, err := RunUSBRec(ctx, m, &cmds.Builder{}, USBRecOptions{
		OutDir:            outDir,
		Mode:              USBRecModeCardTee,
		RingMB:            32,
		PullBytes:         32 * 1024,
		IdlePollBackoff:   2 * time.Millisecond,
		PrioVerifyTimeout: time.Second,
		PrioPollInterval:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunUSBRec on SIGINT cancel returned error: %v", err)
	}
	if res.StopReason != "cancelled" || !res.Disarmed || len(m.disarmCalls) != 1 || m.disarmCalls[0] != 0 {
		t.Fatalf("expected clean graceful disarm on SIGINT: reason=%q disarmed=%v calls=%v", res.StopReason, res.Disarmed, m.disarmCalls)
	}
	if len(m.appModeCalls) != 2 || m.appModeCalls[0] != 1 || m.appModeCalls[1] != 0 {
		t.Fatalf("expected balanced 0x9435 [1,0] on SIGINT, got %v", m.appModeCalls)
	}
	if res.PrioPreserve == nil || !res.PrioPreserve.Restored || m.prio.sysMode != Z8SysModeCoolIdle {
		t.Fatalf("expected cool Transfer Priority restore on SIGINT: prio=%+v sys=%d", res.PrioPreserve, m.prio.sysMode)
	}
	// Partial .NEV file MUST be fsync'd & closed with all pulled bytes preserved.
	gotNEV, err := os.ReadFile(filepath.Join(outDir, "DSC_0099.NEV"))
	if err != nil || !bytes.Equal(gotNEV, chunk) {
		t.Fatalf("partial NEV not preserved on SIGINT: err=%v len=%d", err, len(gotNEV))
	}
	if len(res.Files) != 1 || !res.Files[0].Synced || !res.Files[0].Closed {
		t.Fatalf("expected partial NEV synced+closed: %+v", res.Files)
	}
}

func TestRunUSBRecPreflightGuardsAndCameraShutdown(t *testing.T) {
	// (a) Thermal ceiling refusal prevents Shooting wakeup, 0x9435, and 0x94F2 ARM.
	t.Run("thermal_gate_blocks_wakeup", func(t *testing.T) {
		m := newMockUSBRecSession("transfer", 0x00822665)
		m.prio.cmosRaw = int16(60.5 * 16)
		_, err := RunUSBRec(context.Background(), m, &cmds.Builder{}, USBRecOptions{
			OutDir:            t.TempDir(),
			PrioVerifyTimeout: 200 * time.Millisecond,
			PrioPollInterval:  5 * time.Millisecond,
		})
		if !errors.Is(err, ErrThermalCeiling) {
			t.Fatalf("expected ErrThermalCeiling, got %v", err)
		}
		if len(m.appModeCalls) != 0 || m.armed || m.prio.sysMode != Z8SysModeCoolIdle {
			t.Fatalf("thermal block must not arm or leave transfer mode: app=%v armed=%v sys=%d", m.appModeCalls, m.armed, m.prio.sysMode)
		}
	})

	// (b) Bitrate exceeded on 5 Gbps link blocks ARM and restores cool Transfer Priority.
	t.Run("bitrate_gate_blocks_arm_and_restores_cool", func(t *testing.T) {
		m := newMockUSBRecSession("transfer", 0x00822664) // 5 Gbps
		res, err := RunUSBRec(context.Background(), m, &cmds.Builder{}, USBRecOptions{
			OutDir:            t.TempDir(),
			BitrateCheck:      true,
			CodecProfile:      "nraw-8k60-high",
			PrioVerifyTimeout: time.Second,
			PrioPollInterval:  5 * time.Millisecond,
		})
		if !errors.Is(err, ErrUSBRecBitrateExceeded) {
			t.Fatalf("expected ErrUSBRecBitrateExceeded, got %v", err)
		}
		if res.Armed || len(m.appModeCalls) != 0 {
			t.Fatalf("must abort before 0x9435/ARM on bitrate fail: armed=%v app=%v", res.Armed, m.appModeCalls)
		}
		if m.prio.sysMode != Z8SysModeCoolIdle || res.PrioPreserve == nil || !res.PrioPreserve.Restored {
			t.Fatalf("expected cool Transfer Priority restored after bitrate abort: sys=%d prio=%+v", m.prio.sysMode, res.PrioPreserve)
		}
	})

	// (c) Camera SHUTDOWN flag triggers immediate clean exit + fsync + disarm.
	t.Run("camera_shutdown_flag_exits_cleanly", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeOpen, FD: 7}, []byte("SHUT.MP4")))
		buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeWriteData, FD: 7, FileOffset: 0}, []byte("ftypmp42")))

		m := newMockUSBRecSession("shooting", 0x00822665)
		m.streamBytes = buf.Bytes()
		m.shutdownAt = 1
		res, err := RunUSBRec(context.Background(), m, &cmds.Builder{}, USBRecOptions{
			OutDir:          t.TempDir(),
			PullBytes:       16 * 1024,
			IdlePollBackoff: 2 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("camera shutdown path failed: %v", err)
		}
		if !res.CameraShutdown || res.StopReason != "camera-shutdown" || !res.Disarmed {
			t.Fatalf("expected clean camera-shutdown exit: %+v", res)
		}
	})

	// (d) CLOSE final-size mismatch errors loudly and force-disarms cleanly.
	t.Run("close_size_mismatch_errors_loudly", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeOpen, FD: 9}, []byte("BAD.MOV")))
		buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeWriteData, FD: 9, FileOffset: 0}, []byte("12345678")))
		buf.Write(EncodeUSBRecRecord(USBRecRecHdr{RecType: USBRecTypeClose, FD: 9, FileOffset: 9999}, nil))

		m := newMockUSBRecSession("transfer", 0x00822665)
		m.streamBytes = buf.Bytes()
		res, err := RunUSBRec(context.Background(), m, &cmds.Builder{}, USBRecOptions{
			OutDir:            t.TempDir(),
			PullBytes:         16 * 1024,
			StopOnClose:       true,
			IdlePollBackoff:   2 * time.Millisecond,
			PrioVerifyTimeout: time.Second,
			PrioPollInterval:  5 * time.Millisecond,
		})
		if err == nil || !strings.Contains(err.Error(), "final size mismatch") {
			t.Fatalf("expected final size mismatch error, got %v", err)
		}
		if !res.Disarmed || m.prio.sysMode != Z8SysModeCoolIdle {
			t.Fatalf("expected disarm + cool restore on writer error: disarmed=%v sys=%d", res.Disarmed, m.prio.sysMode)
		}
	})
}
