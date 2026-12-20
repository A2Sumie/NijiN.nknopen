// SPDX-License-Identifier: Apache-2.0
// Clean-room host client for Nikon Z 8 (v3.12) NKNPROBE.BIN Item #6
// zero-0xF001 diagnostics (64-bit VA Mem R/W, Patch Integrity Audit, Live
// Health, EL1 Crash Ring "NKCR", one-command DiagBundle) and streaming USB
// online OTA ("NKNM" v1 push + hot-reload verification).
//
// Zero camera firmware bytes are included. All wire opcodes, flags, and struct
// offsets match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Frozen wire constants for Item #6 diagnostics & streaming USB OTA.
const (
	NKNAuditMagic     uint32 = 0x54445541 // "AUDT" LE
	NKNAuditVersion   uint32 = 1
	NKNAuditHdrSize   uint32 = 48
	NKNAuditEntrySize uint32 = 24

	NKNHealthMagic   uint32 = 0x48544C48 // "HLTH" LE
	NKNHealthVersion uint32 = 1
	NKNHealthSize    uint32 = 256

	NKCRVA         uint64 = 0x0000000E10150000
	NKCRPA         uint64 = 0x0000000A10150000
	NKCRMagic      uint32 = 0x52434B4E // "NKCR" LE
	NKCRRecMagic   uint32 = 0x4352434E // "NCRC" LE
	NKCRVersion    uint16 = 1
	NKCRHdrSize    uint32 = 64
	NKCRRecSize    uint32 = 1024
	NKCRRecCRCOff  uint32 = 1020
	NKCRDefaultCap uint32 = 8
	NKCRTotalSize  uint32 = NKCRHdrSize + NKCRDefaultCap*NKCRRecSize // 8256 B

	NKNPatchKindText   uint8 = 0
	NKNPatchKindData32 uint8 = 1
	NKNPatchKindData16 uint8 = 2
	NKNPatchKindBlock  uint8 = 3

	NKNPatchStOK        uint8 = 0
	NKNPatchStReverted  uint8 = 1
	NKNPatchStClobbered uint8 = 2
	NKNPatchStFault     uint8 = 3

	NKNOTATargetMod   uint32 = 1 // NKNMOD.BIN   @ Cave #2 0x412A4000 / Cave #1 0x40990000
	NKNOTATargetProbe uint32 = 2 // NKNPROBE.BIN @ 0x40B00000
	NKNOTATargetACM   uint32 = 3 // NKNACM.BIN   @ 0x40B10000

	SZOffTimingTable  uint32 = 0x0E2ED0
	SZTimingRowCount  int    = 14
	SZTimingRowStride uint32 = 0xC0
)

var zero4Payload = []byte{0, 0, 0, 0}

// ============================================================================
// 1. Enhanced Zero-0xF001 64-bit VA Memory Read / Write (0x94F0/0x94F1 0x01)
// ============================================================================

// MemReadResult holds the bytes and optional EL1 fault state from NativeMemReadEx.
type MemReadResult struct {
	VA          uint64     `json:"va"`
	VAHex       string     `json:"va_hex"`
	Requested   uint32     `json:"requested"`
	BytesCopied uint32     `json:"bytes_copied"`
	Flags       uint32     `json:"flags"`
	Data        []byte     `json:"-"`
	DataHex     string     `json:"data_hex,omitempty"`
	Faulted     bool       `json:"faulted"`
	FaultESR    uint64     `json:"fault_esr,omitempty"`
	FaultESRHex string     `json:"fault_esr_hex,omitempty"`
	FaultFAR    uint64     `json:"fault_far,omitempty"`
	FaultFARHex string     `json:"fault_far_hex,omitempty"`
	Fault       *FaultInfo `json:"fault,omitempty"`
}

// MemWriteResult holds the written byte count and optional EL1 fault state from NativeMemWriteEx.
type MemWriteResult struct {
	VA           uint64     `json:"va"`
	VAHex        string     `json:"va_hex"`
	Requested    uint32     `json:"requested"`
	BytesWritten uint32     `json:"bytes_written"`
	Flags        uint32     `json:"flags"`
	Faulted      bool       `json:"faulted"`
	FaultESR     uint64     `json:"fault_esr,omitempty"`
	FaultESRHex  string     `json:"fault_esr_hex,omitempty"`
	FaultFAR     uint64     `json:"fault_far,omitempty"`
	FaultFARHex  string     `json:"fault_far_hex,omitempty"`
	Fault        *FaultInfo `json:"fault,omitempty"`
}

func (c *ProbeClient) requireNativePTP(op string) error {
	if !c.hasNativePTP() {
		return fmt.Errorf("%s requires NKNPROBE.BIN native PTP extension (0x94F0/0x94F1, zero 0xF001); ensure NKNPROBE.BIN is loaded", op)
	}
	return nil
}

// NativeMemReadEx performs fault-guarded 64-bit VA memory reads strictly over
// zero-0xF001 native PTP 0x94F0(NKNPTP_IN_READ_MEM), chunking up to 32 KiB
// (<= 60 KiB wire cap) and returning any partial bytes plus decoded ESR/FAR cleanly.
func (c *ProbeClient) NativeMemReadEx(va uint64, length uint32, flags uint32) (*MemReadResult, error) {
	if length == 0 {
		return nil, fmt.Errorf("mem-read length must be >= 1")
	}
	if flags&NKNMemFlagMMIO32 != 0 && ((va&3) != 0 || (length&3) != 0) {
		return nil, fmt.Errorf("mem-read with MMIO32 requires 4-byte aligned VA (0x%016x) and length (%d)", va, length)
	}
	if err := c.requireNativePTP("mem-read"); err != nil {
		return nil, err
	}

	out := &MemReadResult{
		VA:        va,
		VAHex:     fmt.Sprintf("0x%016x", va),
		Requested: length,
		Flags:     flags,
		Data:      make([]byte, 0, length),
	}

	var off uint32
	for off < length {
		chunk := length - off
		if chunk > NKNMemDefaultChunk {
			chunk = NKNMemDefaultChunk
		}
		cur := va + uint64(off)
		res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadMem, uint32(cur), uint32(cur>>32), chunk, flags))
		if err != nil {
			out.BytesCopied = uint32(len(out.Data))
			out.DataHex = hex.EncodeToString(out.Data)
			return out, fmt.Errorf("0x94F0 READ_MEM(0x%016x, %dB, flags=0x%x) transport: %w", cur, chunk, flags, err)
		}
		if !res.OK {
			out.BytesCopied = uint32(len(out.Data))
			out.DataHex = hex.EncodeToString(out.Data)
			return out, fmt.Errorf("0x94F0 READ_MEM(0x%016x, %dB, flags=0x%x) rejected: %s", cur, chunk, flags, res.String())
		}

		copied := uint32(len(res.Data))
		if len(res.Params) >= 1 {
			copied = res.Params[0]
		}
		if int(copied) > len(res.Data) {
			copied = uint32(len(res.Data))
		}
		if copied > 0 {
			out.Data = append(out.Data, res.Data[:copied]...)
		}
		out.BytesCopied = uint32(len(out.Data))

		if len(res.Params) >= 4 && res.Params[1] != 0 {
			esr := uint64(res.Params[1])
			far := uint64(res.Params[2]) | (uint64(res.Params[3]) << 32)
			out.Faulted = true
			out.FaultESR = esr
			out.FaultESRHex = fmt.Sprintf("0x%016x", esr)
			out.FaultFAR = far
			out.FaultFARHex = fmt.Sprintf("0x%016x", far)
			out.Fault = makeFaultInfo(esr, far, 0)
			out.DataHex = hex.EncodeToString(out.Data)
			return out, nil
		}
		if copied == 0 {
			out.DataHex = hex.EncodeToString(out.Data)
			return out, fmt.Errorf("0x94F0 READ_MEM(0x%016x) returned 0 bytes without fault (want %dB)", cur, chunk)
		}
		off += copied
		if copied < chunk {
			out.DataHex = hex.EncodeToString(out.Data)
			return out, fmt.Errorf("0x94F0 READ_MEM(0x%016x) short read: got %dB want %dB", cur, copied, chunk)
		}
	}

	out.BytesCopied = uint32(len(out.Data))
	out.DataHex = hex.EncodeToString(out.Data)
	return out, nil
}

// NativeMemWriteEx performs fault-guarded 64-bit VA memory writes strictly over
// zero-0xF001 native PTP 0x94F1(NKNPTP_OUT_WRITE_MEM), chunking up to 32 KiB
// (<= 60 KiB wire cap) and decoding any EL1 fault ESR/FAR cleanly.
func (c *ProbeClient) NativeMemWriteEx(va uint64, data []byte, flags uint32) (*MemWriteResult, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("mem-write data cannot be empty")
	}
	if flags&NKNMemFlagMMIO32 != 0 && ((va&3) != 0 || (len(data)&3) != 0) {
		return nil, fmt.Errorf("mem-write with MMIO32 requires 4-byte aligned VA (0x%016x) and length (%d)", va, len(data))
	}
	if err := c.requireNativePTP("mem-write"); err != nil {
		return nil, err
	}

	out := &MemWriteResult{
		VA:        va,
		VAHex:     fmt.Sprintf("0x%016x", va),
		Requested: uint32(len(data)),
		Flags:     flags,
	}

	const maxChunk = int(NKNMemDefaultChunk)
	for off := 0; off < len(data); {
		end := off + maxChunk
		if end > len(data) {
			end = len(data)
		}
		chunk := data[off:end]
		cur := va + uint64(off)
		res, err := c.sess.Exec(nknPTPOutCmd(c.b, chunk, NKNPTPOutWriteMem, uint32(cur), uint32(cur>>32), flags))
		if err != nil {
			return out, fmt.Errorf("0x94F1 WRITE_MEM(0x%016x, %dB, flags=0x%x) transport: %w", cur, len(chunk), flags, err)
		}
		if !res.OK {
			return out, fmt.Errorf("0x94F1 WRITE_MEM(0x%016x, %dB, flags=0x%x) rejected: %s", cur, len(chunk), flags, res.String())
		}

		written := uint32(len(chunk))
		if len(res.Params) >= 1 {
			written = res.Params[0]
		}
		if int(written) > len(chunk) {
			written = uint32(len(chunk))
		}
		out.BytesWritten += written

		if len(res.Params) >= 3 && res.Params[1] != 0 {
			esr := uint64(res.Params[1])
			far := uint64(res.Params[2])
			if len(res.Params) >= 4 {
				far |= uint64(res.Params[3]) << 32
			}
			out.Faulted = true
			out.FaultESR = esr
			out.FaultESRHex = fmt.Sprintf("0x%016x", esr)
			out.FaultFAR = far
			out.FaultFARHex = fmt.Sprintf("0x%016x", far)
			out.Fault = makeFaultInfo(esr, far, 0)
			return out, nil
		}
		if written == 0 {
			return out, fmt.Errorf("0x94F1 WRITE_MEM(0x%016x) wrote 0 bytes without fault (want %dB)", cur, len(chunk))
		}
		off += int(written)
		if int(written) < len(chunk) {
			return out, fmt.Errorf("0x94F1 WRITE_MEM(0x%016x) short write: wrote %dB want %dB", cur, written, len(chunk))
		}
	}
	return out, nil
}

// ============================================================================
// 2. Live Patch Integrity Audit (0x94F0 subcmd 0x07, "AUDT" v1)
// ============================================================================

// PatchKindName returns a human-readable patch slot kind label.
func PatchKindName(kind uint8) string {
	switch kind {
	case NKNPatchKindText:
		return "text"
	case NKNPatchKindData32:
		return "data32"
	case NKNPatchKindData16:
		return "data16"
	case NKNPatchKindBlock:
		return "block"
	default:
		return fmt.Sprintf("kind_%d", kind)
	}
}

// PatchStatusName returns a human-readable audit status label.
func PatchStatusName(st uint8) string {
	switch st {
	case NKNPatchStOK:
		return "OK"
	case NKNPatchStReverted:
		return "REVERTED"
	case NKNPatchStClobbered:
		return "CLOBBERED"
	case NKNPatchStFault:
		return "FAULT"
	default:
		return fmt.Sprintf("STATUS_%d", st)
	}
}

// PatchGroupName returns the symbolic mod_patch_group name matching firmware/nknmod/mod_patch.h.
func PatchGroupName(grp uint16) string {
	names := [...]string{
		"NONE", "CH_RAWPRE", "CH_SPEED", "OPENGATE", "LUMASHARP",
		"DGO_PPC", "ETTR_EXIF", "USB_SPEED", "USB_PTP", "DX_UNLOCK",
		"CODEC", "JPEG_QUAL", "LUT", "NRAW_BPP", "MF_SUBJ",
		"MF_ZOOM", "KEY_SWALLOW", "HERAW_BPP", "AUTO_MINTV", "PROBE_OVL",
		"OSD_HW", "BLACK_HOLE", "ALT_GAIN", "TIMING", "HCG_CTRL",
	}
	if int(grp) < len(names) {
		return names[grp]
	}
	return fmt.Sprintf("GRP_%d", grp)
}

// PatchAuditEntry decodes one 24-byte audit record from 0x94F0(0x07).
type PatchAuditEntry struct {
	VA             uint64 `json:"va"`
	VAHex          string `json:"va_hex"`
	ExpectedWord   uint32 `json:"expected_word"`
	ExpectedHex    string `json:"expected_hex"`
	ActualWord     uint32 `json:"actual_word"`
	ActualHex      string `json:"actual_hex"`
	Group          uint16 `json:"group"`
	GroupName      string `json:"group_name"`
	Kind           uint8  `json:"kind"`
	KindName       string `json:"kind_name"`
	Status         uint8  `json:"status"`
	StatusName     string `json:"status_name"`
	OrigWord       uint32 `json:"orig_word"`
	OrigHex        string `json:"orig_hex"`
}

// PatchAuditReport decodes the 48 B "AUDT" v1 header plus entry_count x 24 B entries.
type PatchAuditReport struct {
	CapturedAt     string            `json:"captured_at"`
	Magic          uint32            `json:"magic"`
	Version        uint32            `json:"version"`
	TotalActive    uint32            `json:"total_active"`
	OKCount        uint32            `json:"ok_count"`
	RevertedCount  uint32            `json:"reverted_count"`
	ClobberedCount uint32            `json:"clobbered_count"`
	FaultCount     uint32            `json:"fault_count"`
	PTPHookOK      bool              `json:"ptp_hook_ok"`
	Spi8HookOK     bool              `json:"spi8_hook_ok"`
	ExcHookOK      bool              `json:"exc_hook_ok"`
	PatchFailCount uint32            `json:"patch_fail_count"`
	EntryCount     uint32            `json:"entry_count"`
	AllOK          bool              `json:"all_ok"`
	Entries        []PatchAuditEntry `json:"entries"`
}

// EncodePatchAuditReport serializes a PatchAuditReport to exact wire format (for tests).
func EncodePatchAuditReport(r *PatchAuditReport) []byte {
	n := uint32(len(r.Entries))
	buf := make([]byte, int(NKNAuditHdrSize)+int(n)*int(NKNAuditEntrySize))
	le := binary.LittleEndian
	magic := r.Magic
	if magic == 0 {
		magic = NKNAuditMagic
	}
	ver := r.Version
	if ver == 0 {
		ver = NKNAuditVersion
	}
	b2u := func(b bool) uint32 {
		if b {
			return 1
		}
		return 0
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint32(buf[0x04:], ver)
	le.PutUint32(buf[0x08:], r.TotalActive)
	le.PutUint32(buf[0x0C:], r.OKCount)
	le.PutUint32(buf[0x10:], r.RevertedCount)
	le.PutUint32(buf[0x14:], r.ClobberedCount)
	le.PutUint32(buf[0x18:], r.FaultCount)
	le.PutUint32(buf[0x1C:], b2u(r.PTPHookOK))
	le.PutUint32(buf[0x20:], b2u(r.Spi8HookOK))
	le.PutUint32(buf[0x24:], b2u(r.ExcHookOK))
	le.PutUint32(buf[0x28:], r.PatchFailCount)
	le.PutUint32(buf[0x2C:], n)

	for i, e := range r.Entries {
		off := int(NKNAuditHdrSize) + i*int(NKNAuditEntrySize)
		le.PutUint64(buf[off+0x00:], e.VA)
		le.PutUint32(buf[off+0x08:], e.ExpectedWord)
		le.PutUint32(buf[off+0x0C:], e.ActualWord)
		le.PutUint16(buf[off+0x10:], e.Group)
		buf[off+0x12] = e.Kind
		buf[off+0x13] = e.Status
		le.PutUint32(buf[off+0x14:], e.OrigWord)
	}
	return buf
}

// DecodePatchAuditReport parses the 48 B header + entry_count x 24 B entries from 0x94F0(0x07).
func DecodePatchAuditReport(raw []byte) (*PatchAuditReport, error) {
	if len(raw) < int(NKNAuditHdrSize) {
		return nil, fmt.Errorf("patch audit response too short: %dB < %dB", len(raw), NKNAuditHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNAuditMagic {
		return nil, fmt.Errorf("patch audit bad magic 0x%08x (want 0x%08x \"AUDT\")", magic, NKNAuditMagic)
	}
	ver := le.Uint32(raw[0x04:0x08])
	if ver != NKNAuditVersion {
		return nil, fmt.Errorf("patch audit unsupported version %d (want %d)", ver, NKNAuditVersion)
	}
	entryCount := le.Uint32(raw[0x2C:0x30])
	need := uint64(NKNAuditHdrSize) + uint64(entryCount)*uint64(NKNAuditEntrySize)
	if uint64(len(raw)) < need {
		return nil, fmt.Errorf("patch audit truncated: got %dB, need %dB for %d entries", len(raw), need, entryCount)
	}

	rep := &PatchAuditReport{
		CapturedAt:     time.Now().UTC().Format(time.RFC3339),
		Magic:          magic,
		Version:        ver,
		TotalActive:    le.Uint32(raw[0x08:0x0C]),
		OKCount:        le.Uint32(raw[0x0C:0x10]),
		RevertedCount:  le.Uint32(raw[0x10:0x14]),
		ClobberedCount: le.Uint32(raw[0x14:0x18]),
		FaultCount:     le.Uint32(raw[0x18:0x1C]),
		PTPHookOK:      le.Uint32(raw[0x1C:0x20]) != 0,
		Spi8HookOK:     le.Uint32(raw[0x20:0x24]) != 0,
		ExcHookOK:      le.Uint32(raw[0x24:0x28]) != 0,
		PatchFailCount: le.Uint32(raw[0x28:0x2C]),
		EntryCount:     entryCount,
		Entries:        make([]PatchAuditEntry, 0, entryCount),
	}

	for i := uint32(0); i < entryCount; i++ {
		off := int(NKNAuditHdrSize) + int(i)*int(NKNAuditEntrySize)
		va := le.Uint64(raw[off+0x00 : off+0x08])
		expW := le.Uint32(raw[off+0x08 : off+0x0C])
		actW := le.Uint32(raw[off+0x0C : off+0x10])
		grp := le.Uint16(raw[off+0x10 : off+0x12])
		kind := raw[off+0x12]
		st := raw[off+0x13]
		origW := le.Uint32(raw[off+0x14 : off+0x18])
		rep.Entries = append(rep.Entries, PatchAuditEntry{
			VA:           va,
			VAHex:        fmt.Sprintf("0x%016x", va),
			ExpectedWord: expW,
			ExpectedHex:  fmt.Sprintf("0x%08x", expW),
			ActualWord:   actW,
			ActualHex:    fmt.Sprintf("0x%08x", actW),
			Group:        grp,
			GroupName:    PatchGroupName(grp),
			Kind:         kind,
			KindName:     PatchKindName(kind),
			Status:       st,
			StatusName:   PatchStatusName(st),
			OrigWord:     origW,
			OrigHex:      fmt.Sprintf("0x%08x", origW),
		})
	}
	rep.AllOK = rep.RevertedCount == 0 && rep.ClobberedCount == 0 && rep.FaultCount == 0 &&
		rep.PTPHookOK && rep.Spi8HookOK && rep.ExcHookOK
	return rep, nil
}

// AuditPatches queries 0x94F0(NKNPTP_IN_AUDIT_PATCHES) with zero 0xF001.
func (c *ProbeClient) AuditPatches() (*PatchAuditReport, error) {
	if err := c.requireNativePTP("audit"); err != nil {
		return nil, err
	}
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInAuditPatches))
	if err != nil {
		return nil, fmt.Errorf("0x94F0 AUDIT_PATCHES transport: %w", err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x94F0 AUDIT_PATCHES rejected: %s", res.String())
	}
	return DecodePatchAuditReport(res.Data)
}

// PrintPatchAuditReport formats a concise human-readable patch integrity report.
func PrintPatchAuditReport(w io.Writer, rep *PatchAuditReport) {
	if w == nil || rep == nil {
		return
	}
	verdict := "CLEAN"
	if !rep.AllOK {
		verdict = "ATTENTION"
	}
	fmt.Fprintf(w, "Nikon Z 8 Live Patch Integrity Audit [%s] (AUDT v%d)\n", verdict, rep.Version)
	fmt.Fprintf(w, "  Active Slots : total=%d ok=%d reverted=%d clobbered=%d fault=%d patch_fails=%d\n",
		rep.TotalActive, rep.OKCount, rep.RevertedCount, rep.ClobberedCount, rep.FaultCount, rep.PatchFailCount)
	fmt.Fprintf(w, "  Core Hooks   : ptp_hook=%v spi8_hook=%v exc_hook=%v\n",
		rep.PTPHookOK, rep.Spi8HookOK, rep.ExcHookOK)
	if len(rep.Entries) > 0 {
		fmt.Fprintf(w, "  %-18s %-11s %-6s %-9s %-10s %-10s %-10s\n",
			"VA", "GROUP", "KIND", "STATUS", "EXPECTED", "ACTUAL", "ORIG")
		for _, e := range rep.Entries {
			fmt.Fprintf(w, "  %-18s %-11s %-6s %-9s %-10s %-10s %-10s\n",
				e.VAHex, e.GroupName, e.KindName, e.StatusName, e.ExpectedHex, e.ActualHex, e.OrigHex)
		}
	}
}

// ============================================================================
// 3. Live System Health Snapshot (0x94F0 subcmd 0x08, "HLTH" v1, 256 B)
// ============================================================================

// HealthReport decodes the exact 256-byte "HLTH" v1 telemetry struct from 0x94F0(0x08).
type HealthReport struct {
	CapturedAt           string    `json:"captured_at"`
	Magic                uint32    `json:"magic"`
	Version              uint32    `json:"version"`
	TSUs                 uint32    `json:"ts_us"`
	LoopTicks            uint32    `json:"loop_ticks"`
	ActivePatches        uint32    `json:"active_patches"`
	PatchFailCount       uint32    `json:"patch_fail_count"`
	NKDLBootGen          uint32    `json:"nkdl_boot_gen"`
	NKDLResumeGen        uint32    `json:"nkdl_resume_gen"`
	NKDLEvtTotal         uint32    `json:"nkdl_evt_total"`
	NKCRCrashCount       uint32    `json:"nkcr_crash_count"`
	NKCRLastELR          uint64    `json:"nkcr_last_elr"`
	NKCRLastELRHex       string    `json:"nkcr_last_elr_hex"`
	NKCRLastESR          uint64    `json:"nkcr_last_esr"`
	NKCRLastESRHex       string    `json:"nkcr_last_esr_hex"`
	NKCRLastESRDesc      string    `json:"nkcr_last_esr_desc,omitempty"`
	CtxMode              uint32    `json:"ctx_mode"`
	CtxHMAX              uint16    `json:"ctx_hmax"`
	CtxVMAX              uint16    `json:"ctx_vmax"`
	SZInfoPtr            uint64    `json:"sz_info_ptr"`
	SZInfoPtrHex         string    `json:"sz_info_ptr_hex"`
	RAMVDCnt             uint64    `json:"ram_vd_cnt"`
	DualStream           uint32    `json:"dual_stream"`
	TGCh1Ctrl            uint32    `json:"tg_ch1_ctrl"`
	TGCh1HMAX            uint32    `json:"tg_ch1_hmax"`
	TGCh1VMAX            uint32    `json:"tg_ch1_vmax"`
	SLVS0Status          uint32    `json:"slvs0_status"`
	SLVS0ErrOr           uint32    `json:"slvs0_err_or"`
	SLVS0Dims            uint32    `json:"slvs0_dims"`
	SLVS1Status          uint32    `json:"slvs1_status"`
	SLVS1ErrOr           uint32    `json:"slvs1_err_or"`
	SLVS1Dims            uint32    `json:"slvs1_dims"`
	LvRawSlotMask        uint32    `json:"lvraw_slot_mask"`
	LvRawTypedLen        uint32    `json:"lvraw_typed_len"`
	SROStatus            uint32    `json:"sro_status"`
	SROCnt0              uint32    `json:"sro_cnt0"`
	Disp1ZOrder          uint32    `json:"disp1_zorder"`
	GRCH1PalSel          uint32    `json:"grch1_pal_sel"`
	GRCH1RegEn           uint32    `json:"grch1_reg_en"`
	OSDGuardRearms       uint32    `json:"osd_guard_rearms"`
	OSDFlags             uint32    `json:"osd_flags"`
	MFMode               uint32    `json:"mf_mode"`
	MFFocusMode          uint32    `json:"mf_focus_mode"`
	MFMountClass         uint32    `json:"mf_mount_class"`
	MFFlags              uint32    `json:"mf_flags"`
	MFDefocusQ8Um        int32     `json:"mf_defocus_q8um"`
	MFDefocusUm          float64   `json:"mf_defocus_um"`
	MFCurPos             int32     `json:"mf_cur_pos"`
	MFTargetPos          int32     `json:"mf_target_pos"`
	MFKz                 uint32    `json:"mf_kz"`
	LensFNom0p1          uint32    `json:"lens_f_nom_0p1"`
	LensFNomMm           float64   `json:"lens_f_nom_mm"`
	LensFEff0p1          uint32    `json:"lens_f_eff_0p1"`
	LensFEffMm           float64   `json:"lens_f_eff_mm"`
	LensMagQ14           uint32    `json:"lens_mag_q14"`
	LensMag              float64   `json:"lens_mag"`
	ModPayloadSize       uint32    `json:"mod_payload_size"`
	ModPayloadCRC32      uint32    `json:"mod_payload_crc32"`
	ModPayloadCRC32Hex   string    `json:"mod_payload_crc32_hex"`
	ProbePayloadSize     uint32    `json:"probe_payload_size"`
	ProbePayloadCRC32    uint32    `json:"probe_payload_crc32"`
	ProbePayloadCRC32Hex string    `json:"probe_payload_crc32_hex"`
	OTAState             uint32    `json:"ota_state"`
	StubBuild            string    `json:"stub_build,omitempty"`
	ModBuild             string    `json:"mod_build,omitempty"`
	ProbeBuild           string    `json:"probe_build,omitempty"`
}

func copyCStr12(dst []byte, s string) {
	b := []byte(s)
	if len(b) > 11 {
		b = b[:11]
	}
	copy(dst, b)
}

// EncodeHealthReport serializes a HealthReport to exact 256 B LE (for tests).
func EncodeHealthReport(h *HealthReport) []byte {
	buf := make([]byte, NKNHealthSize)
	le := binary.LittleEndian
	magic := h.Magic
	if magic == 0 {
		magic = NKNHealthMagic
	}
	ver := h.Version
	if ver == 0 {
		ver = NKNHealthVersion
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint32(buf[0x04:], ver)
	le.PutUint32(buf[0x08:], h.TSUs)
	le.PutUint32(buf[0x0C:], h.LoopTicks)
	le.PutUint32(buf[0x10:], h.ActivePatches)
	le.PutUint32(buf[0x14:], h.PatchFailCount)
	le.PutUint32(buf[0x18:], h.NKDLBootGen)
	le.PutUint32(buf[0x1C:], h.NKDLResumeGen)
	le.PutUint32(buf[0x20:], h.NKDLEvtTotal)
	le.PutUint32(buf[0x24:], h.NKCRCrashCount)
	le.PutUint64(buf[0x28:], h.NKCRLastELR)
	le.PutUint64(buf[0x30:], h.NKCRLastESR)
	le.PutUint32(buf[0x38:], h.CtxMode)
	le.PutUint16(buf[0x3C:], h.CtxHMAX)
	le.PutUint16(buf[0x3E:], h.CtxVMAX)
	le.PutUint64(buf[0x40:], h.SZInfoPtr)
	le.PutUint64(buf[0x48:], h.RAMVDCnt)
	le.PutUint32(buf[0x50:], h.DualStream)
	le.PutUint32(buf[0x54:], h.TGCh1Ctrl)
	le.PutUint32(buf[0x58:], h.TGCh1HMAX)
	le.PutUint32(buf[0x5C:], h.TGCh1VMAX)
	le.PutUint32(buf[0x60:], h.SLVS0Status)
	le.PutUint32(buf[0x64:], h.SLVS0ErrOr)
	le.PutUint32(buf[0x68:], h.SLVS0Dims)
	le.PutUint32(buf[0x6C:], h.SLVS1Status)
	le.PutUint32(buf[0x70:], h.SLVS1ErrOr)
	le.PutUint32(buf[0x74:], h.SLVS1Dims)
	le.PutUint32(buf[0x78:], h.LvRawSlotMask)
	le.PutUint32(buf[0x7C:], h.LvRawTypedLen)
	le.PutUint32(buf[0x80:], h.SROStatus)
	le.PutUint32(buf[0x84:], h.SROCnt0)
	le.PutUint32(buf[0x88:], h.Disp1ZOrder)
	le.PutUint32(buf[0x8C:], h.GRCH1PalSel)
	le.PutUint32(buf[0x90:], h.GRCH1RegEn)
	le.PutUint32(buf[0x94:], h.OSDGuardRearms)
	le.PutUint32(buf[0x98:], h.OSDFlags)
	le.PutUint32(buf[0x9C:], h.MFMode)
	le.PutUint32(buf[0xA0:], h.MFFocusMode)
	le.PutUint32(buf[0xA4:], h.MFMountClass)
	le.PutUint32(buf[0xA8:], h.MFFlags)
	le.PutUint32(buf[0xAC:], uint32(h.MFDefocusQ8Um))
	le.PutUint32(buf[0xB0:], uint32(h.MFCurPos))
	le.PutUint32(buf[0xB4:], uint32(h.MFTargetPos))
	le.PutUint32(buf[0xB8:], h.MFKz)
	le.PutUint32(buf[0xBC:], h.LensFNom0p1)
	le.PutUint32(buf[0xC0:], h.LensFEff0p1)
	le.PutUint32(buf[0xC4:], h.LensMagQ14)
	le.PutUint32(buf[0xC8:], h.ModPayloadSize)
	le.PutUint32(buf[0xCC:], h.ModPayloadCRC32)
	le.PutUint32(buf[0xD0:], h.ProbePayloadSize)
	le.PutUint32(buf[0xD4:], h.ProbePayloadCRC32)
	le.PutUint32(buf[0xD8:], h.OTAState)
	copyCStr12(buf[0xDC:0xE8], h.StubBuild)
	copyCStr12(buf[0xE8:0xF4], h.ModBuild)
	copyCStr12(buf[0xF4:0x100], h.ProbeBuild)
	return buf
}

// DecodeHealthReport parses the 256-byte "HLTH" v1 payload from 0x94F0(0x08).
func DecodeHealthReport(raw []byte) (*HealthReport, error) {
	if len(raw) < int(NKNHealthSize) {
		return nil, fmt.Errorf("health response too short: %dB < %dB", len(raw), NKNHealthSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNHealthMagic {
		return nil, fmt.Errorf("health bad magic 0x%08x (want 0x%08x \"HLTH\")", magic, NKNHealthMagic)
	}
	ver := le.Uint32(raw[0x04:0x08])
	if ver != NKNHealthVersion {
		return nil, fmt.Errorf("health unsupported version %d (want %d)", ver, NKNHealthVersion)
	}
	lastELR := le.Uint64(raw[0x28:0x30])
	lastESR := le.Uint64(raw[0x30:0x38])
	szPtr := le.Uint64(raw[0x40:0x48])
	defocusQ8 := int32(le.Uint32(raw[0xAC:0xB0]))
	fNom := le.Uint32(raw[0xBC:0xC0])
	fEff := le.Uint32(raw[0xC0:0xC4])
	magQ14 := le.Uint32(raw[0xC4:0xC8])
	modCRC := le.Uint32(raw[0xCC:0xD0])
	probeCRC := le.Uint32(raw[0xD4:0xD8])

	rep := &HealthReport{
		CapturedAt:           time.Now().UTC().Format(time.RFC3339),
		Magic:                magic,
		Version:              ver,
		TSUs:                 le.Uint32(raw[0x08:0x0C]),
		LoopTicks:            le.Uint32(raw[0x0C:0x10]),
		ActivePatches:        le.Uint32(raw[0x10:0x14]),
		PatchFailCount:       le.Uint32(raw[0x14:0x18]),
		NKDLBootGen:          le.Uint32(raw[0x18:0x1C]),
		NKDLResumeGen:        le.Uint32(raw[0x1C:0x20]),
		NKDLEvtTotal:         le.Uint32(raw[0x20:0x24]),
		NKCRCrashCount:       le.Uint32(raw[0x24:0x28]),
		NKCRLastELR:          lastELR,
		NKCRLastELRHex:       fmt.Sprintf("0x%016x", lastELR),
		NKCRLastESR:          lastESR,
		NKCRLastESRHex:       fmt.Sprintf("0x%016x", lastESR),
		CtxMode:              le.Uint32(raw[0x38:0x3C]),
		CtxHMAX:              le.Uint16(raw[0x3C:0x3E]),
		CtxVMAX:              le.Uint16(raw[0x3E:0x40]),
		SZInfoPtr:            szPtr,
		SZInfoPtrHex:         fmt.Sprintf("0x%016x", szPtr),
		RAMVDCnt:             le.Uint64(raw[0x48:0x50]),
		DualStream:           le.Uint32(raw[0x50:0x54]),
		TGCh1Ctrl:            le.Uint32(raw[0x54:0x58]),
		TGCh1HMAX:            le.Uint32(raw[0x58:0x5C]),
		TGCh1VMAX:            le.Uint32(raw[0x5C:0x60]),
		SLVS0Status:          le.Uint32(raw[0x60:0x64]),
		SLVS0ErrOr:           le.Uint32(raw[0x64:0x68]),
		SLVS0Dims:            le.Uint32(raw[0x68:0x6C]),
		SLVS1Status:          le.Uint32(raw[0x6C:0x70]),
		SLVS1ErrOr:           le.Uint32(raw[0x70:0x74]),
		SLVS1Dims:            le.Uint32(raw[0x74:0x78]),
		LvRawSlotMask:        le.Uint32(raw[0x78:0x7C]),
		LvRawTypedLen:        le.Uint32(raw[0x7C:0x80]),
		SROStatus:            le.Uint32(raw[0x80:0x84]),
		SROCnt0:              le.Uint32(raw[0x84:0x88]),
		Disp1ZOrder:          le.Uint32(raw[0x88:0x8C]),
		GRCH1PalSel:          le.Uint32(raw[0x8C:0x90]),
		GRCH1RegEn:           le.Uint32(raw[0x90:0x94]),
		OSDGuardRearms:       le.Uint32(raw[0x94:0x98]),
		OSDFlags:             le.Uint32(raw[0x98:0x9C]),
		MFMode:               le.Uint32(raw[0x9C:0xA0]),
		MFFocusMode:          le.Uint32(raw[0xA0:0xA4]),
		MFMountClass:         le.Uint32(raw[0xA4:0xA8]),
		MFFlags:              le.Uint32(raw[0xA8:0xAC]),
		MFDefocusQ8Um:        defocusQ8,
		MFDefocusUm:          float64(defocusQ8) / 256.0,
		MFCurPos:             int32(le.Uint32(raw[0xB0:0xB4])),
		MFTargetPos:          int32(le.Uint32(raw[0xB4:0xB8])),
		MFKz:                 le.Uint32(raw[0xB8:0xBC]),
		LensFNom0p1:          fNom,
		LensFNomMm:           float64(fNom) / 10.0,
		LensFEff0p1:          fEff,
		LensFEffMm:           float64(fEff) / 10.0,
		LensMagQ14:           magQ14,
		LensMag:              float64(magQ14) / 16384.0,
		ModPayloadSize:       le.Uint32(raw[0xC8:0xCC]),
		ModPayloadCRC32:      modCRC,
		ModPayloadCRC32Hex:   fmt.Sprintf("0x%08x", modCRC),
		ProbePayloadSize:     le.Uint32(raw[0xD0:0xD4]),
		ProbePayloadCRC32:    probeCRC,
		ProbePayloadCRC32Hex: fmt.Sprintf("0x%08x", probeCRC),
		OTAState:             le.Uint32(raw[0xD8:0xDC]),
		StubBuild:            decodeCStrASCII(raw[0xDC:0xE8]),
		ModBuild:             decodeCStrASCII(raw[0xE8:0xF4]),
		ProbeBuild:           decodeCStrASCII(raw[0xF4:0x100]),
	}
	if lastESR != 0 {
		rep.NKCRLastESRDesc = DescribeEL1ESR(lastESR)
	}
	return rep, nil
}

// Health queries 0x94F0(NKNPTP_IN_HEALTH) with zero 0xF001.
func (c *ProbeClient) Health() (*HealthReport, error) {
	if err := c.requireNativePTP("health"); err != nil {
		return nil, err
	}
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInHealth))
	if err != nil {
		return nil, fmt.Errorf("0x94F0 HEALTH transport: %w", err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x94F0 HEALTH rejected: %s", res.String())
	}
	return DecodeHealthReport(res.Data)
}

// PrintHealthReport renders a concise human-readable health summary to w.
func PrintHealthReport(w io.Writer, h *HealthReport) {
	if w == nil || h == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 Live System Health (HLTH v%d, ts=%dus, ticks=%d)\n", h.Version, h.TSUs, h.LoopTicks)
	fmt.Fprintf(w, "  Modules / OTA : NKNMOD=%dB crc=%s | NKNPROBE=%dB crc=%s | ota_state=%d\n",
		h.ModPayloadSize, h.ModPayloadCRC32Hex, h.ProbePayloadSize, h.ProbePayloadCRC32Hex, h.OTAState)
	if h.StubBuild != "" || h.ModBuild != "" || h.ProbeBuild != "" {
		sb, mb, pb := h.StubBuild, h.ModBuild, h.ProbeBuild
		if sb == "" {
			sb = "-"
		}
		if mb == "" {
			mb = "-"
		}
		if pb == "" {
			pb = "-"
		}
		fmt.Fprintf(w, "  Builds        : stub=%s mod=%s probe=%s\n", sb, mb, pb)
	}
	fmt.Fprintf(w, "  Patches / Log : active=%d fail=%d | NKDL boot=%d resume=%d evts=%d\n",
		h.ActivePatches, h.PatchFailCount, h.NKDLBootGen, h.NKDLResumeGen, h.NKDLEvtTotal)
	fmt.Fprintf(w, "  EL1 Crashes   : count=%d last_elr=%s last_esr=%s",
		h.NKCRCrashCount, h.NKCRLastELRHex, h.NKCRLastESRHex)
	if h.NKCRLastESRDesc != "" {
		fmt.Fprintf(w, " (%s)", h.NKCRLastESRDesc)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  Sensor / TG   : mode=%d HMAX=%d VMAX=%d dual=%d ram_vd=%d sz_info=%s\n",
		h.CtxMode, h.CtxHMAX, h.CtxVMAX, h.DualStream, h.RAMVDCnt, h.SZInfoPtrHex)
	fmt.Fprintf(w, "                  TG1 ctrl=0x%08x hmax=0x%08x vmax=0x%08x\n",
		h.TGCh1Ctrl, h.TGCh1HMAX, h.TGCh1VMAX)
	fmt.Fprintf(w, "  SLVS-EC / SRO : L0 st=0x%08x err=0x%08x dims=0x%08x | L1 st=0x%08x err=0x%08x dims=0x%08x\n",
		h.SLVS0Status, h.SLVS0ErrOr, h.SLVS0Dims, h.SLVS1Status, h.SLVS1ErrOr, h.SLVS1Dims)
	fmt.Fprintf(w, "                  LvRaw mask=0x%08x typed_len=%d | SRO st=0x%08x cnt0=%d\n",
		h.LvRawSlotMask, h.LvRawTypedLen, h.SROStatus, h.SROCnt0)
	fmt.Fprintf(w, "  OSD / GRCH1   : zorder=0x%08x pal_sel=0x%08x reg_en=0x%08x rearms=%d flags=0x%08x\n",
		h.Disp1ZOrder, h.GRCH1PalSel, h.GRCH1RegEn, h.OSDGuardRearms, h.OSDFlags)
	fmt.Fprintf(w, "  MF / Lens     : mode=%d af=%d mount=%d flags=0x%x defocus=%+.1fum pos=%d->%d kz=%d | f=%.1f/%.1fmm mag=%.3fx\n",
		h.MFMode, h.MFFocusMode, h.MFMountClass, h.MFFlags, h.MFDefocusUm,
		h.MFCurPos, h.MFTargetPos, h.MFKz, h.LensFNomMm, h.LensFEffMm, h.LensMag)
}

// ============================================================================
// 4. EL1 Crash Log Ring "NKCR" (0x94F0 subcmd 0x09, 64 B + 8 x 1024 B = 8256 B)
// ============================================================================

// CrashRingHeader matches nkcr_hdr_t (64 bytes LE) in firmware/nknmod/nknprobe_abi.h byte-for-byte.
type CrashRingHeader struct {
	Magic        uint32    `json:"magic"`
	Version      uint16    `json:"version"`
	HdrSize      uint16    `json:"hdr_size"`
	RecSize      uint32    `json:"rec_size"`
	Capacity     uint32    `json:"capacity"`
	WrSeq        uint32    `json:"wr_seq"`
	TotalCrashes uint32    `json:"total_crashes"`
	TickKHz      uint32    `json:"tick_khz"`
	LastELR      uint64    `json:"last_elr"`
	LastELRHex   string    `json:"last_elr_hex"`
	LastESR      uint64    `json:"last_esr"`
	LastESRHex   string    `json:"last_esr_hex"`
	LastFAR      uint64    `json:"last_far"`
	LastFARHex   string    `json:"last_far_hex"`
	LastCNTPCT   uint64    `json:"last_cntpct"`
	Reserved     [2]uint32 `json:"reserved,omitempty"`
}

// CrashKindName returns a readable label for nkcr_rec_t.kind.
func CrashKindName(kind uint32) string {
	switch kind {
	case 0:
		return "EL1_SYNC"
	case 3:
		return "EL1_SERROR"
	default:
		return fmt.Sprintf("KIND_%d", kind)
	}
}

// CrashRecord decodes one 1024-byte nkcr_rec_t slot with IEEE CRC-32 check over [0x000..0x3FC).
type CrashRecord struct {
	SlotIndex     int        `json:"slot_index"`
	Magic         uint32     `json:"magic"`
	Seq           uint32     `json:"seq"`
	Kind          uint32     `json:"kind"`
	KindName      string     `json:"kind_name"`
	CPU           uint32     `json:"cpu_id"`
	StackWords    uint32     `json:"stack_words"`
	BootGen       uint32     `json:"boot_gen"`
	CNTPCT        uint64     `json:"cntpct"`
	MPIDR         uint64     `json:"mpidr"`
	MPIDRHex      string     `json:"mpidr_hex"`
	ESR           uint64     `json:"esr"`
	ESRHex        string     `json:"esr_hex"`
	ESRDesc       string     `json:"esr_desc"`
	FAR           uint64     `json:"far"`
	FARHex        string     `json:"far_hex"`
	ELR           uint64     `json:"elr"`
	ELRHex        string     `json:"elr_hex"`
	SPSR          uint64     `json:"spsr"`
	SPSRHex       string     `json:"spsr_hex"`
	SP            uint64     `json:"sp_pre"`
	SPHex         string     `json:"sp_pre_hex"`
	X             [31]uint64 `json:"regs"`
	StackTail     [32]uint64 `json:"stack_tail"`
	OvlState      uint32     `json:"ovl_state"`
	FrameVA       uint64     `json:"frame_va"`
	FrameVAHex    string     `json:"frame_va_hex"`
	StoredCRC32   uint32     `json:"stored_crc32"`
	ComputedCRC32 uint32     `json:"computed_crc32"`
	CRCValid      bool       `json:"crc_valid"`
	Corrupt       bool       `json:"corrupt"`
}

// CrashRingReport holds the decoded NKCR ring header, populated slots, and raw bytes.
type CrashRingReport struct {
	CapturedAt   string          `json:"captured_at"`
	Source       string          `json:"source,omitempty"`
	Header       CrashRingHeader `json:"header"`
	ValidCount   int             `json:"valid_count"`
	CorruptCount int             `json:"corrupt_count"`
	Records      []CrashRecord   `json:"records"`
	RawBytes     []byte          `json:"-"`
}

// EncodeCrashRecord serializes a CrashRecord into exact 1024 B LE matching nkcr_rec_t
// in firmware/nknmod/nknprobe_abi.h (IEEE CRC-32 at +0x3FC over [0x000..0x3FC)).
func EncodeCrashRecord(r CrashRecord) []byte {
	buf := make([]byte, NKCRRecSize)
	le := binary.LittleEndian
	magic := r.Magic
	if magic == 0 {
		magic = NKCRRecMagic
	}
	le.PutUint32(buf[0x000:], magic)
	le.PutUint32(buf[0x004:], r.Seq)
	le.PutUint32(buf[0x008:], r.Kind)
	le.PutUint32(buf[0x00C:], r.CPU)
	le.PutUint32(buf[0x010:], r.StackWords)
	le.PutUint32(buf[0x014:], r.BootGen)
	le.PutUint64(buf[0x018:], r.CNTPCT)
	le.PutUint64(buf[0x020:], r.MPIDR)
	le.PutUint64(buf[0x028:], r.ESR)
	le.PutUint64(buf[0x030:], r.FAR)
	le.PutUint64(buf[0x038:], r.ELR)
	le.PutUint64(buf[0x040:], r.SPSR)
	le.PutUint64(buf[0x048:], r.SP)
	for i := 0; i < 31; i++ {
		le.PutUint64(buf[0x050+i*8:], r.X[i])
	}
	for i := 0; i < 32; i++ {
		le.PutUint64(buf[0x148+i*8:], r.StackTail[i])
	}
	le.PutUint32(buf[0x248:], r.OvlState)
	le.PutUint64(buf[0x250:], r.FrameVA)
	crc := r.StoredCRC32
	if crc == 0 {
		crc = crc32.ChecksumIEEE(buf[:NKCRRecCRCOff])
	}
	le.PutUint32(buf[NKCRRecCRCOff:], crc)
	return buf
}

// EncodeCrashRing serializes a CrashRingHeader and optional slots into 8256 B (64 + capacity*1024).
func EncodeCrashRing(hdr CrashRingHeader, slots []CrashRecord) []byte {
	capN := hdr.Capacity
	if capN == 0 {
		capN = NKCRDefaultCap
	}
	recSz := hdr.RecSize
	if recSz == 0 {
		recSz = NKCRRecSize
	}
	hdrSz := hdr.HdrSize
	if hdrSz == 0 {
		hdrSz = uint16(NKCRHdrSize)
	}
	wrSeq := hdr.WrSeq
	if wrSeq == 0 && hdr.TotalCrashes != 0 {
		wrSeq = hdr.TotalCrashes
	}
	buf := make([]byte, int(NKCRHdrSize)+int(capN)*int(NKCRRecSize))
	le := binary.LittleEndian
	magic := hdr.Magic
	if magic == 0 {
		magic = NKCRMagic
	}
	ver := hdr.Version
	if ver == 0 {
		ver = NKCRVersion
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint16(buf[0x04:], ver)
	le.PutUint16(buf[0x06:], hdrSz)
	le.PutUint32(buf[0x08:], recSz)
	le.PutUint32(buf[0x0C:], capN)
	le.PutUint32(buf[0x10:], wrSeq)
	le.PutUint32(buf[0x14:], hdr.TickKHz)
	le.PutUint64(buf[0x18:], hdr.LastELR)
	le.PutUint64(buf[0x20:], hdr.LastESR)
	le.PutUint64(buf[0x28:], hdr.LastFAR)
	le.PutUint64(buf[0x30:], hdr.LastCNTPCT)
	le.PutUint32(buf[0x38:], hdr.Reserved[0])
	le.PutUint32(buf[0x3C:], hdr.Reserved[1])
	for _, s := range slots {
		if s.SlotIndex < 0 || uint32(s.SlotIndex) >= capN {
			continue
		}
		off := int(NKCRHdrSize) + s.SlotIndex*int(NKCRRecSize)
		copy(buf[off:off+int(NKCRRecSize)], EncodeCrashRecord(s))
	}
	return buf
}

// DecodeCrashRing decodes an 8256 B (64 B nkcr_hdr_t + capacity x 1024 B nkcr_rec_t) ring image.
func DecodeCrashRing(raw []byte) (*CrashRingReport, error) {
	if len(raw) < int(NKCRHdrSize) {
		return nil, fmt.Errorf("NKCR crash ring too short: %dB < %dB", len(raw), NKCRHdrSize)
	}
	le := binary.LittleEndian
	wrSeq := le.Uint32(raw[0x10:0x14])
	lastELR := le.Uint64(raw[0x18:0x20])
	lastESR := le.Uint64(raw[0x20:0x28])
	lastFAR := le.Uint64(raw[0x28:0x30])
	hdr := CrashRingHeader{
		Magic:        le.Uint32(raw[0x00:0x04]),
		Version:      le.Uint16(raw[0x04:0x06]),
		HdrSize:      le.Uint16(raw[0x06:0x08]),
		RecSize:      le.Uint32(raw[0x08:0x0C]),
		Capacity:     le.Uint32(raw[0x0C:0x10]),
		WrSeq:        wrSeq,
		TotalCrashes: wrSeq,
		TickKHz:      le.Uint32(raw[0x14:0x18]),
		LastELR:      lastELR,
		LastELRHex:   fmt.Sprintf("0x%016x", lastELR),
		LastESR:      lastESR,
		LastESRHex:   fmt.Sprintf("0x%016x", lastESR),
		LastFAR:      lastFAR,
		LastFARHex:   fmt.Sprintf("0x%016x", lastFAR),
		LastCNTPCT:   le.Uint64(raw[0x30:0x38]),
		Reserved:     [2]uint32{le.Uint32(raw[0x38:0x3C]), le.Uint32(raw[0x3C:0x40])},
	}
	if hdr.Magic != NKCRMagic {
		return nil, fmt.Errorf("NKCR bad magic 0x%08x (want 0x%08x \"NKCR\")", hdr.Magic, NKCRMagic)
	}
	if hdr.Version != NKCRVersion {
		return nil, fmt.Errorf("NKCR unsupported version %d (want %d)", hdr.Version, NKCRVersion)
	}
	if hdr.HdrSize < uint16(NKCRHdrSize) || hdr.RecSize != NKCRRecSize {
		return nil, fmt.Errorf("NKCR invalid hdr_size=%d rec_size=%d (want 64 / 1024)", hdr.HdrSize, hdr.RecSize)
	}
	if hdr.Capacity == 0 || hdr.Capacity > 64 {
		return nil, fmt.Errorf("NKCR invalid capacity %d", hdr.Capacity)
	}
	need := uint64(hdr.HdrSize) + uint64(hdr.Capacity)*uint64(NKCRRecSize)
	if uint64(len(raw)) < need {
		return nil, fmt.Errorf("NKCR truncated: got %dB, need %dB for %d slots", len(raw), need, hdr.Capacity)
	}

	rep := &CrashRingReport{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Header:     hdr,
		Records:    []CrashRecord{},
		RawBytes:   append([]byte(nil), raw[:need]...),
	}

	for i := uint32(0); i < hdr.Capacity; i++ {
		off := int(hdr.HdrSize) + int(i)*int(NKCRRecSize)
		slot := raw[off : off+int(NKCRRecSize)]
		recMagic := le.Uint32(slot[0x000:0x004])
		if recMagic == 0 {
			continue // empty slot
		}
		kind := le.Uint32(slot[0x008:0x00C])
		mpidr := le.Uint64(slot[0x020:0x028])
		esr := le.Uint64(slot[0x028:0x030])
		far := le.Uint64(slot[0x030:0x038])
		elr := le.Uint64(slot[0x038:0x040])
		spsr := le.Uint64(slot[0x040:0x048])
		sp := le.Uint64(slot[0x048:0x050])
		frameVA := le.Uint64(slot[0x250:0x258])
		storedCRC := le.Uint32(slot[NKCRRecCRCOff : NKCRRecCRCOff+4])
		calcCRC := crc32.ChecksumIEEE(slot[:NKCRRecCRCOff])
		crcOK := recMagic == NKCRRecMagic && storedCRC == calcCRC

		rec := CrashRecord{
			SlotIndex:     int(i),
			Magic:         recMagic,
			Seq:           le.Uint32(slot[0x004:0x008]),
			Kind:          kind,
			KindName:      CrashKindName(kind),
			CPU:           le.Uint32(slot[0x00C:0x010]),
			StackWords:    le.Uint32(slot[0x010:0x014]),
			BootGen:       le.Uint32(slot[0x014:0x018]),
			CNTPCT:        le.Uint64(slot[0x018:0x020]),
			MPIDR:         mpidr,
			MPIDRHex:      fmt.Sprintf("0x%016x", mpidr),
			ESR:           esr,
			ESRHex:        fmt.Sprintf("0x%016x", esr),
			ESRDesc:       DescribeEL1ESR(esr),
			FAR:           far,
			FARHex:        fmt.Sprintf("0x%016x", far),
			ELR:           elr,
			ELRHex:        fmt.Sprintf("0x%016x", elr),
			SPSR:          spsr,
			SPSRHex:       fmt.Sprintf("0x%016x", spsr),
			SP:            sp,
			SPHex:         fmt.Sprintf("0x%016x", sp),
			OvlState:      le.Uint32(slot[0x248:0x24C]),
			FrameVA:       frameVA,
			FrameVAHex:    fmt.Sprintf("0x%016x", frameVA),
			StoredCRC32:   storedCRC,
			ComputedCRC32: calcCRC,
			CRCValid:      crcOK,
			Corrupt:       !crcOK,
		}
		for r := 0; r < 31; r++ {
			rec.X[r] = le.Uint64(slot[0x050+r*8 : 0x058+r*8])
		}
		for s := 0; s < 32; s++ {
			rec.StackTail[s] = le.Uint64(slot[0x148+s*8 : 0x150+s*8])
		}
		if crcOK {
			rep.ValidCount++
		} else {
			rep.CorruptCount++
		}
		rep.Records = append(rep.Records, rec)
	}
	return rep, nil
}

// ReadCrashRing reads and decodes the full 8256 B EL1 crash ring via 0x94F0(0x09) with zero 0xF001.
func (c *ProbeClient) ReadCrashRing() (*CrashRingReport, error) {
	if err := c.requireNativePTP("crash-log"); err != nil {
		return nil, err
	}
	res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadNKCR, 0, 0))
	if err != nil {
		return nil, fmt.Errorf("0x94F0 READ_NKCR transport: %w", err)
	}
	if !res.OK {
		return nil, fmt.Errorf("0x94F0 READ_NKCR rejected: %s", res.String())
	}
	rep, err := DecodeCrashRing(res.Data)
	if err != nil {
		return nil, err
	}
	rep.Source = "live_native_ptp"
	return rep, nil
}

// PrintCrashRingReport renders a human-readable EL1 crash ring summary to w.
func PrintCrashRingReport(w io.Writer, rep *CrashRingReport) {
	if w == nil || rep == nil {
		return
	}
	h := rep.Header
	fmt.Fprintf(w, "Nikon Z 8 EL1 Crash Ring (NKCR v%d, cap=%d, wr_seq=%d, tick_khz=%d)\n",
		h.Version, h.Capacity, h.WrSeq, h.TickKHz)
	if h.WrSeq > 0 {
		fmt.Fprintf(w, "  Last Crash      : ELR=%s ESR=%s FAR=%s cntpct=%d\n",
			h.LastELRHex, h.LastESRHex, h.LastFARHex, h.LastCNTPCT)
	}
	fmt.Fprintf(w, "  Slots Populated : valid=%d corrupt=%d\n", rep.ValidCount, rep.CorruptCount)
	if len(rep.Records) == 0 {
		fmt.Fprintln(w, "  (0 EL1 crashes recorded)")
		return
	}
	for _, r := range rep.Records {
		crcTag := "CRC_OK"
		if !r.CRCValid {
			crcTag = fmt.Sprintf("CRC_CORRUPT(stored=0x%08x calc=0x%08x)", r.StoredCRC32, r.ComputedCRC32)
		}
		fmt.Fprintf(w, "  [slot %d] seq=%d %s boot=%d cpu=%d stack=%dw cntpct=%d [%s]\n",
			r.SlotIndex, r.Seq, r.KindName, r.BootGen, r.CPU, r.StackWords, r.CNTPCT, crcTag)
		fmt.Fprintf(w, "           ELR=%s  ESR=%s (%s)  FAR=%s\n", r.ELRHex, r.ESRHex, r.ESRDesc, r.FARHex)
		fmt.Fprintf(w, "           SP=%s   SPSR=%s  LR(x30)=0x%016x\n", r.SPHex, r.SPSRHex, r.X[30])
		fmt.Fprintf(w, "           x0=0x%016x x1=0x%016x x2=0x%016x x3=0x%016x\n",
			r.X[0], r.X[1], r.X[2], r.X[3])
	}
}

// ============================================================================
// 5. One-Command Zero-0xF001 Diagnostic Bundle (DiagBundle)
// ============================================================================

// DiagBundleOpts configures ProbeClient.DiagBundle.
type DiagBundleOpts struct {
	IncludeSpi8Page0 bool
	IncludeSZTiming  bool
	TimingFrames     uint32 // 0 skips timing_measure.json
	TimingTimeoutMs  uint32 // default 1500
	Progress         io.Writer
}

// SZTimingRow decodes one 0xc0-byte row from SZ_Info + 0xe2ed0.
type SZTimingRow struct {
	Row       int      `json:"row"`
	OffsetHex string   `json:"offset_hex"`
	VAHex     string   `json:"va_hex"`
	Words     []uint32 `json:"words_u32"`
	RawHex    string   `json:"raw_hex"`
}

// SZTimingRowsDump holds the 14 x 0xc0 B SZ_Info timing table read via NativeMemReadEx.
type SZTimingRowsDump struct {
	CapturedAt  string        `json:"captured_at"`
	SZInfoPtr   uint64        `json:"sz_info_ptr"`
	SZInfoHex   string        `json:"sz_info_ptr_hex"`
	TableVA     uint64        `json:"table_va"`
	TableVAHex  string        `json:"table_va_hex"`
	RowCount    int           `json:"row_count"`
	RowStride   uint32        `json:"row_stride"`
	BytesCopied uint32        `json:"bytes_copied"`
	Faulted     bool          `json:"faulted"`
	Fault       *FaultInfo    `json:"fault,omitempty"`
	Rows        []SZTimingRow `json:"rows"`
}

// DiagBundleFile describes one file written into the diagnostic bundle directory.
type DiagBundleFile struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// DiagBundleSummary is persisted to manifest.json and returned by DiagBundle.
type DiagBundleSummary struct {
	CapturedAt     string            `json:"captured_at"`
	OutDir         string            `json:"out_dir"`
	ZeroF001       bool              `json:"zero_f001"`
	ElapsedMs      int64             `json:"elapsed_ms"`
	PTPInfo        NativePTPInfo     `json:"ptp_info"`
	PatchAuditOK   *bool             `json:"patch_audit_ok,omitempty"`
	CrashCount     *uint32           `json:"crash_count,omitempty"`
	NKDLEvtTotal   *uint32           `json:"nkdl_evt_total,omitempty"`
	Spi8RingCount  int               `json:"spi8_ring_count"`
	Files          []DiagBundleFile  `json:"files"`
	SectionErrors  map[string]string `json:"section_errors,omitempty"`
}

type spi8RingBundleDump struct {
	CapturedAt  string           `json:"captured_at"`
	NextCursor  uint32           `json:"next_cursor"`
	HostOverrun uint32           `json:"host_overrun"`
	FWDropped   uint32           `json:"fw_dropped"`
	Count       int              `json:"count"`
	Records     []Spi8RingRecord `json:"records"`
}

// DiagBundle executes a 100% zero-0xF001 one-command diagnostic dump using only
// native PTP 0x94F0/0x94F1 transactions and writes structured JSON, raw rings,
// SUMMARY.txt, and manifest.json into outDir.
func (c *ProbeClient) DiagBundle(outDir string, opts DiagBundleOpts) (*DiagBundleSummary, error) {
	if strings.TrimSpace(outDir) == "" {
		return nil, fmt.Errorf("diag-bundle requires a non-empty --out-dir")
	}
	if err := c.requireNativePTP("diag-bundle"); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create diag-bundle dir %s: %w", outDir, err)
	}

	t0 := time.Now()
	sum := &DiagBundleSummary{
		CapturedAt:    t0.UTC().Format(time.RFC3339),
		OutDir:        outDir,
		ZeroF001:      true,
		PTPInfo:       c.nativeInfo,
		Files:         []DiagBundleFile{},
		SectionErrors: map[string]string{},
	}

	writeBytes := func(name string, data []byte) error {
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		sum.Files = append(sum.Files, DiagBundleFile{Name: name, Bytes: int64(len(data))})
		return nil
	}
	writeJSON := func(name string, v any) error {
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return writeBytes(name, append(raw, '\n'))
	}
	logStep := func(msg string) {
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[diag-bundle] %s\n", msg)
		}
	}

	// 1. Health (0x94F0 0x08)
	logStep("reading live health (0x94F0 0x08)...")
	healthRep, err := c.Health()
	if err != nil {
		sum.SectionErrors["health"] = err.Error()
	} else {
		if werr := writeJSON("health.json", healthRep); werr != nil {
			return nil, fmt.Errorf("write health.json: %w", werr)
		}
	}

	// 2. Patch Integrity Audit (0x94F0 0x07)
	logStep("auditing active patches (0x94F0 0x07)...")
	auditRep, err := c.AuditPatches()
	if err != nil {
		sum.SectionErrors["patch_audit"] = err.Error()
	} else {
		allOK := auditRep.AllOK
		sum.PatchAuditOK = &allOK
		if werr := writeJSON("patch_audit.json", auditRep); werr != nil {
			return nil, fmt.Errorf("write patch_audit.json: %w", werr)
		}
	}

	// 3. EL1 Crash Ring NKCR (0x94F0 0x09)
	logStep("reading EL1 crash ring NKCR (0x94F0 0x09)...")
	crashRep, err := c.ReadCrashRing()
	if err != nil {
		sum.SectionErrors["crash_ring"] = err.Error()
	} else {
		cnt := crashRep.Header.TotalCrashes
		sum.CrashCount = &cnt
		if werr := writeJSON("crash_ring.json", crashRep); werr != nil {
			return nil, fmt.Errorf("write crash_ring.json: %w", werr)
		}
		if len(crashRep.RawBytes) > 0 {
			if werr := writeBytes("nkcr_raw.bin", crashRep.RawBytes); werr != nil {
				return nil, fmt.Errorf("write nkcr_raw.bin: %w", werr)
			}
		}
	}

	// 4. Persistent NKDL Diagnostic Ring (0x94F0 0x03)
	logStep("reading persistent NKDL ring (0x94F0 0x03)...")
	nkdlRep, err := c.ReadDiagRing(true)
	if err != nil {
		sum.SectionErrors["nkdl"] = err.Error()
	} else {
		evts := nkdlRep.Header.EvtTotal
		sum.NKDLEvtTotal = &evts
		if werr := writeJSON("nkdl_decoded.json", nkdlRep); werr != nil {
			return nil, fmt.Errorf("write nkdl_decoded.json: %w", werr)
		}
		if len(nkdlRep.RawBytes) > 0 {
			if werr := writeBytes("nkdl_raw.bin", nkdlRep.RawBytes); werr != nil {
				return nil, fmt.Errorf("write nkdl_raw.bin: %w", werr)
			}
		}
	}

	// 5. Atomic DGO & Stream Topology State (0x94F0 0x02 CMD 16)
	logStep("reading DGO/sensor topology state (CMD 16 via 0x94F0)...")
	dgoRep, err := c.ReadDGOState()
	if err != nil {
		sum.SectionErrors["dgo_state"] = err.Error()
	} else {
		if werr := writeJSON("dgo_state.json", dgoRep); werr != nil {
			return nil, fmt.Errorf("write dgo_state.json: %w", werr)
		}
	}

	// 6. Optional Live Timing Audit (0x94F0 0x02 CMD 15)
	var timingRep *TimingAuditReport
	if opts.TimingFrames > 0 {
		tmo := opts.TimingTimeoutMs
		if tmo == 0 {
			tmo = 1500
		}
		logStep(fmt.Sprintf("measuring sensor readout timing (%d frames via 0x94F0)...", opts.TimingFrames))
		timingRep, err = c.RunTimingAudit(opts.TimingFrames, tmo)
		if err != nil {
			sum.SectionErrors["timing_measure"] = err.Error()
		} else {
			if werr := writeJSON("timing_measure.json", timingRep); werr != nil {
				return nil, fmt.Errorf("write timing_measure.json: %w", werr)
			}
		}
	}

	// 7. SPI8 Sniffer Ring (0x94F0 0x05)
	logStep("draining SPI8 sniffer ring (0x94F0 0x05)...")
	ringRecs, nextCur, overrun, fwDrop, err := c.DrainSpi8Ring(0)
	if err != nil {
		sum.SectionErrors["spi8_ring"] = err.Error()
	} else {
		if ringRecs == nil {
			ringRecs = []Spi8RingRecord{}
		}
		sum.Spi8RingCount = len(ringRecs)
		ringDump := spi8RingBundleDump{
			CapturedAt:  time.Now().UTC().Format(time.RFC3339),
			NextCursor:  nextCur,
			HostOverrun: overrun,
			FWDropped:   fwDrop,
			Count:       len(ringRecs),
			Records:     ringRecs,
		}
		if werr := writeJSON("spi8_ring.json", ringDump); werr != nil {
			return nil, fmt.Errorf("write spi8_ring.json: %w", werr)
		}
	}

	// 8. Optional IMX609 SPI8 Page 0 Dump (0x94F0 0x02 CMD 14)
	if opts.IncludeSpi8Page0 {
		logStep("dumping IMX609 SPI8 page 0 (0x0000..0x00FF via 0x94F0)...")
		p0, perr := c.Spi8DumpRange(0x0000, 0x0100)
		if perr != nil {
			sum.SectionErrors["spi8_page0"] = perr.Error()
		} else {
			if werr := writeJSON("spi8_page0.json", p0); werr != nil {
				return nil, fmt.Errorf("write spi8_page0.json: %w", werr)
			}
		}
	}

	// 9. Optional SZ_Info Timing Rows (14 x 0xc0 B from sz_info_ptr + 0xe2ed0 via NativeMemReadEx)
	if opts.IncludeSZTiming {
		var szPtr uint64
		if healthRep != nil && healthRep.SZInfoPtr != 0 {
			szPtr = healthRep.SZInfoPtr
		} else if dgoRep != nil && dgoRep.SZInfoPtr != 0 {
			szPtr = dgoRep.SZInfoPtr
		}
		if szPtr == 0 {
			sum.SectionErrors["sz_timing_rows"] = "sz_info_ptr is 0 (not available from health or dgo_state)"
		} else {
			tableVA := szPtr + uint64(SZOffTimingTable)
			totalLen := uint32(SZTimingRowCount) * SZTimingRowStride
			logStep(fmt.Sprintf("reading SZ_Info timing rows (14x0xc0B @ 0x%016x via 0x94F0)...", tableVA))
			mr, merr := c.NativeMemReadEx(tableVA, totalLen, 0)
			if merr != nil {
				sum.SectionErrors["sz_timing_rows"] = merr.Error()
			} else {
				dump := decodeSZTimingRows(szPtr, tableVA, mr)
				if werr := writeJSON("sz_timing_rows.json", dump); werr != nil {
					return nil, fmt.Errorf("write sz_timing_rows.json: %w", werr)
				}
			}
		}
	}

	// 10. Human-readable SUMMARY.txt
	var summaryBuf bytes.Buffer
	fmt.Fprintf(&summaryBuf, "Nikon Z 8 Zero-0xF001 Diagnostic Bundle\n")
	fmt.Fprintf(&summaryBuf, "Captured At : %s\n", sum.CapturedAt)
	fmt.Fprintf(&summaryBuf, "Output Dir  : %s\n", outDir)
	fmt.Fprintf(&summaryBuf, "Zero 0xF001 : true (native PTP 0x94F0/0x94F1, calls=%d)\n\n", sum.PTPInfo.PTPCalls)
	if healthRep != nil {
		PrintHealthReport(&summaryBuf, healthRep)
		summaryBuf.WriteByte('\n')
	}
	if auditRep != nil {
		PrintPatchAuditReport(&summaryBuf, auditRep)
		summaryBuf.WriteByte('\n')
	}
	if crashRep != nil {
		PrintCrashRingReport(&summaryBuf, crashRep)
		summaryBuf.WriteByte('\n')
	}
	if nkdlRep != nil {
		PrintNKDLReport(&summaryBuf, nkdlRep, 16)
		summaryBuf.WriteByte('\n')
	}
	if dgoRep != nil {
		fmt.Fprintf(&summaryBuf, "DGO / Readout Topology: %s | 0x0084 live=%s | ram_vd=%d | link_errs=%d\n",
			dgoRep.ReadoutTopology, dgoRep.Reg0084LiveDesc, dgoRep.RAMVDCnt, dgoRep.LinkErrTotal)
	}
	if timingRep != nil {
		fmt.Fprintf(&summaryBuf, "Timing Audit: mode=#%d VD_avg=%dus SOF_EOF=%dus FPS=%.2f link_errs=%d\n",
			timingRep.Budget.ModeID, timingRep.Measure.VDPeriodAvgUs, timingRep.Measure.SOFToEOFAvgUs,
			timingRep.Budget.MeasuredFPS, timingRep.LinkErrTotal)
	}
	fmt.Fprintf(&summaryBuf, "SPI8 Ring Records Drained: %d\n", sum.Spi8RingCount)
	if len(sum.SectionErrors) > 0 {
		fmt.Fprintf(&summaryBuf, "\nSection Errors (%d):\n", len(sum.SectionErrors))
		for k, v := range sum.SectionErrors {
			fmt.Fprintf(&summaryBuf, "  - %s: %s\n", k, v)
		}
	}
	if err := writeBytes("SUMMARY.txt", summaryBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("write SUMMARY.txt: %w", err)
	}

	if len(sum.SectionErrors) == 0 {
		sum.SectionErrors = nil
	}
	sum.ElapsedMs = time.Since(t0).Milliseconds()
	// 11. manifest.json (record manifest itself last)
	manifestRaw, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestRaw = append(manifestRaw, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "manifest.json"), manifestRaw, 0o644); err != nil {
		return nil, fmt.Errorf("write manifest.json: %w", err)
	}
	sum.Files = append(sum.Files, DiagBundleFile{Name: "manifest.json", Bytes: int64(len(manifestRaw))})
	return sum, nil
}

func decodeSZTimingRows(szPtr, tableVA uint64, mr *MemReadResult) *SZTimingRowsDump {
	dump := &SZTimingRowsDump{
		CapturedAt:  time.Now().UTC().Format(time.RFC3339),
		SZInfoPtr:   szPtr,
		SZInfoHex:   fmt.Sprintf("0x%016x", szPtr),
		TableVA:     tableVA,
		TableVAHex:  fmt.Sprintf("0x%016x", tableVA),
		RowCount:    SZTimingRowCount,
		RowStride:   SZTimingRowStride,
		BytesCopied: mr.BytesCopied,
		Faulted:     mr.Faulted,
		Fault:       mr.Fault,
		Rows:        make([]SZTimingRow, 0, SZTimingRowCount),
	}
	le := binary.LittleEndian
	stride := int(SZTimingRowStride)
	for i := 0; i < SZTimingRowCount; i++ {
		start := i * stride
		if start >= len(mr.Data) {
			break
		}
		end := start + stride
		if end > len(mr.Data) {
			end = len(mr.Data)
		}
		rowBytes := mr.Data[start:end]
		nWords := len(rowBytes) / 4
		words := make([]uint32, nWords)
		for w := 0; w < nWords; w++ {
			words[w] = le.Uint32(rowBytes[w*4 : w*4+4])
		}
		off := SZOffTimingTable + uint32(start)
		dump.Rows = append(dump.Rows, SZTimingRow{
			Row:       i,
			OffsetHex: fmt.Sprintf("0x%06x", off),
			VAHex:     fmt.Sprintf("0x%016x", szPtr+uint64(off)),
			Words:     words,
			RawHex:    hex.EncodeToString(rowBytes),
		})
	}
	return dump
}

// ============================================================================
// 6. Streaming USB Online OTA (0x94F1 0x05..0x08, PushNKNModule)
// ============================================================================

// OTATargetName returns the canonical card filename for an OTA target_id.
func OTATargetName(id uint32) string {
	switch id {
	case NKNOTATargetMod:
		return NKNModFileName
	case NKNOTATargetProbe:
		return NKNProbeFileName
	case NKNOTATargetACM:
		return NKNAcmFileName
	default:
		return fmt.Sprintf("TARGET_%d", id)
	}
}

// ResolveOTATarget maps an NKNM container LoadVA to its OTA target_id and filename.
func ResolveOTATarget(loadVA uint64) (targetID uint32, fileName string, err error) {
	if IsValidNKNModBase(loadVA) {
		return NKNOTATargetMod, NKNModFileName, nil
	}
	switch loadVA {
	case NKNProbeLoadVA:
		return NKNOTATargetProbe, NKNProbeFileName, nil
	case NKNAcmLoadVA:
		return NKNOTATargetACM, NKNAcmFileName, nil
	default:
		return 0, "", fmt.Errorf("unsupported NKNM load_va 0x%016x for OTA (want Cave #2 0x%08x, Cave #1 0x%08x, 0x%08x, or 0x%08x)",
			loadVA, NKNModLoadVA, NKNModLegacyLoadVA, NKNProbeLoadVA, NKNAcmLoadVA)
	}
}

// ValidateNKNModuleForOTA reads and locally validates an "NKNM" v1 binary before touching USB.
func ValidateNKNModuleForOTA(path string) (raw []byte, info *NKNModInfo, targetID uint32, targetName string, err error) {
	raw, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("read %s: %w", path, err)
	}
	info, err = ParseNKNContainer(raw, 0, 0)
	if err != nil {
		return nil, nil, 0, "", fmt.Errorf("parse %s: %w", path, err)
	}
	info.Path = path
	if !info.Valid {
		return nil, info, 0, "", fmt.Errorf("invalid NKNM container %s: %s", path, strings.Join(info.Errors, "; "))
	}
	targetID, targetName, err = ResolveOTATarget(info.Header.LoadVA)
	if err != nil {
		return nil, info, 0, "", err
	}
	if targetID == NKNOTATargetMod && !IsValidNKNModRange(info.Header.LoadVA, info.Header.PayloadSize) {
		maxSz := NKNModMaxForLoadVA(info.Header.LoadVA)
		return nil, info, targetID, targetName, fmt.Errorf("NKNMOD payload_size 0x%x (%d B) at 0x%08x exceeds cave window max 0x%x (%d B)",
			info.Header.PayloadSize, info.Header.PayloadSize, info.Header.LoadVA, maxSz, maxSz)
	}
	return raw, info, targetID, targetName, nil
}

// ParseOTASlot parses "" (auto), "A", or "B" into the wire slot_char parameter.
func ParseOTASlot(slot string) (uint32, string, error) {
	s := strings.ToUpper(strings.TrimSpace(slot))
	switch s {
	case "", "AUTO":
		return 0, "auto", nil
	case "A", "A:":
		return uint32('A'), "A", nil
	case "B", "B:":
		return uint32('B'), "B", nil
	default:
		return 0, "", fmt.Errorf("invalid --slot %q (want A, B, or empty for auto)", slot)
	}
}

// OTAPushOpts configures ProbeClient.PushNKNModule.
type OTAPushOpts struct {
	Slot          string        // "", "A", or "B"
	Reload        bool          // commit reload_mode=1 and verify live CRC-32 via INFO + Health
	ChunkSize     uint32        // default 32768 (1..61440)
	ReloadWait    time.Duration // default 300ms
	VerifyRetries int           // default 10
	Progress      io.Writer
}

// OTAPushResult summarizes a completed streaming USB OTA upload and optional hot-reload verification.
type OTAPushResult struct {
	SourcePath         string         `json:"source_path"`
	TargetID           uint32         `json:"target_id"`
	TargetName         string         `json:"target_name"`
	BuildTag           string         `json:"build_tag,omitempty"`
	Slot               string         `json:"slot"`
	FileSize           uint32         `json:"file_size"`
	FileCRC32          uint32         `json:"file_crc32"`
	FileCRC32Hex       string         `json:"file_crc32_hex"`
	PayloadSize        uint32         `json:"payload_size"`
	PayloadCRC32       uint32         `json:"payload_crc32"`
	PayloadCRC32Hex    string         `json:"payload_crc32_hex"`
	ChunkSize          uint32         `json:"chunk_size"`
	ChunksSent         int            `json:"chunks_sent"`
	CommitPayloadCRC32 uint32         `json:"commit_payload_crc32"`
	CommitFileCRC32    uint32         `json:"commit_file_crc32"`
	ReloadRequested    bool           `json:"reload_requested"`
	ReloadArmed        bool           `json:"reload_armed"`
	ReloadVerified     bool           `json:"reload_verified"`
	LiveModCRC32Hex    string         `json:"live_mod_crc32_hex,omitempty"`
	LiveProbeCRC32Hex  string         `json:"live_probe_crc32_hex,omitempty"`
	Aborted            bool           `json:"aborted,omitempty"`
	ElapsedMs          int64          `json:"elapsed_ms"`
	Info               *NKNModInfo    `json:"info,omitempty"`
	PostPTPInfo        *NativePTPInfo `json:"post_ptp_info,omitempty"`
	PostHealth         *HealthReport  `json:"post_health,omitempty"`
}

func (c *ProbeClient) sendOTAAbort() {
	_, _ = c.sess.Exec(nknPTPOutCmd(c.b, zero4Payload, NKNPTPOutOTAAbort))
}

// PushNKNModule locally validates an "NKNM" v1 binary (header + IEEE CRC-32 + load VA)
// BEFORE touching USB, streams it over zero-0xF001 0x94F1 OTA_BEGIN -> OTA_CHUNK -> OTA_COMMIT
// (aborting cleanly via OTA_ABORT on any chunk error), and optionally waits + re-probes
// 0x94F0 INFO + Health() to confirm the new module's CRC-32 is live on-camera.
func (c *ProbeClient) PushNKNModule(path string, opts OTAPushOpts) (*OTAPushResult, error) {
	t0 := time.Now()

	// 1. Validate local NKNM container & options strictly BEFORE touching USB!
	slotChar, slotLabel, err := ParseOTASlot(opts.Slot)
	if err != nil {
		return nil, err
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = NKNMemDefaultChunk
	}
	if chunkSize > NKNMemMaxChunk {
		return nil, fmt.Errorf("OTA chunk size %d exceeds wire max %d", chunkSize, NKNMemMaxChunk)
	}

	raw, info, targetID, targetName, err := ValidateNKNModuleForOTA(path)
	if err != nil {
		return nil, err
	}
	fileCRC := crc32.ChecksumIEEE(raw)

	res := &OTAPushResult{
		SourcePath:      path,
		TargetID:        targetID,
		TargetName:      targetName,
		BuildTag:        info.Header.BuildTag,
		Slot:            slotLabel,
		FileSize:        uint32(len(raw)),
		FileCRC32:       fileCRC,
		FileCRC32Hex:    fmt.Sprintf("0x%08x", fileCRC),
		PayloadSize:     info.Header.PayloadSize,
		PayloadCRC32:    info.ComputedCRC32,
		PayloadCRC32Hex: info.ComputedCRC32Hex,
		ChunkSize:       chunkSize,
		ReloadRequested: opts.Reload,
		Info:            info,
	}

	// 2. Ensure zero-0xF001 native PTP is active.
	if err := c.requireNativePTP("mod push"); err != nil {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, err
	}

	// 3. OTA_BEGIN (0x94F1 0x05)
	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "[ota] BEGIN %s (target=%d, size=%d B, file_crc=0x%08x, payload_crc=0x%08x, slot=%s)\n",
			targetName, targetID, len(raw), fileCRC, info.ComputedCRC32, slotLabel)
	}
	beginRes, err := c.sess.Exec(nknPTPOutCmd(c.b, zero4Payload, NKNPTPOutOTABegin, targetID, uint32(len(raw)), fileCRC, slotChar))
	if err != nil {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("0x94F1 OTA_BEGIN transport: %w", err)
	}
	if !beginRes.OK {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("0x94F1 OTA_BEGIN rejected: %s", beginRes.String())
	}
	if slotChar == 0 && len(beginRes.Params) >= 1 && (beginRes.Params[0] == 'A' || beginRes.Params[0] == 'B') {
		res.Slot = string(rune(beginRes.Params[0]))
	}

	// 4. Stream OTA_CHUNK (0x94F1 0x06); abort cleanly on ANY error!
	for off := 0; off < len(raw); off += int(chunkSize) {
		end := off + int(chunkSize)
		if end > len(raw) {
			end = len(raw)
		}
		chunk := raw[off:end]
		cRes, cerr := c.sess.Exec(nknPTPOutCmd(c.b, chunk, NKNPTPOutOTAChunk, uint32(off)))
		if cerr != nil {
			c.sendOTAAbort()
			res.Aborted = true
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, fmt.Errorf("0x94F1 OTA_CHUNK(off=0x%x, %dB) transport: %w (sent OTA_ABORT)", off, len(chunk), cerr)
		}
		if !cRes.OK {
			c.sendOTAAbort()
			res.Aborted = true
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, fmt.Errorf("0x94F1 OTA_CHUNK(off=0x%x, %dB) rejected: %s (sent OTA_ABORT)", off, len(chunk), cRes.String())
		}
		if len(cRes.Params) >= 1 && cRes.Params[0] != uint32(end) {
			c.sendOTAAbort()
			res.Aborted = true
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, fmt.Errorf("0x94F1 OTA_CHUNK(off=0x%x) cumulative mismatch: got %d want %d (sent OTA_ABORT)",
				off, cRes.Params[0], end)
		}
		res.ChunksSent++
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[ota] CHUNK #%d: %d / %d B (%.1f%%)\n",
				res.ChunksSent, end, len(raw), 100.0*float64(end)/float64(len(raw)))
		}
	}

	// 5. OTA_COMMIT (0x94F1 0x07)
	var reloadMode uint32
	if opts.Reload {
		reloadMode = 1
	}
	commitRes, err := c.sess.Exec(nknPTPOutCmd(c.b, zero4Payload, NKNPTPOutOTACommit, reloadMode))
	if err != nil {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("0x94F1 OTA_COMMIT transport: %w", err)
	}
	if !commitRes.OK {
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("0x94F1 OTA_COMMIT rejected: %s", commitRes.String())
	}
	if len(commitRes.Params) >= 1 {
		res.CommitPayloadCRC32 = commitRes.Params[0]
		if res.CommitPayloadCRC32 != info.ComputedCRC32 {
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, fmt.Errorf("0x94F1 OTA_COMMIT payload_crc32 mismatch: camera=0x%08x want=0x%08x",
				res.CommitPayloadCRC32, info.ComputedCRC32)
		}
	}
	if len(commitRes.Params) >= 2 {
		res.CommitFileCRC32 = commitRes.Params[1]
		if res.CommitFileCRC32 != fileCRC {
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, fmt.Errorf("0x94F1 OTA_COMMIT file_crc32 mismatch: camera=0x%08x want=0x%08x",
				res.CommitFileCRC32, fileCRC)
		}
	}
	if len(commitRes.Params) >= 3 {
		res.ReloadArmed = commitRes.Params[2] != 0
	}

	// 6. Optional hot-reload verification: wait ~300 ms, then re-probe INFO + Health!
	if opts.Reload {
		wait := opts.ReloadWait
		if wait <= 0 {
			wait = 300 * time.Millisecond
		}
		retries := opts.VerifyRetries
		if retries <= 0 {
			retries = 10
		}
		retryGap := wait / 2
		if retryGap < time.Millisecond {
			retryGap = time.Millisecond
		}

		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[ota] COMMIT ok (reload_armed=%v); waiting %s for hot-reload...\n", res.ReloadArmed, wait)
		}
		time.Sleep(wait)

		var lastErr error
		for attempt := 0; attempt < retries; attempt++ {
			c.nativePTP = nativePTPUnknown
			pInfo, ok := c.ProbeNativePTP()
			if !ok {
				lastErr = fmt.Errorf("0x94F0 INFO not ready after reload (attempt %d/%d)", attempt+1, retries)
				time.Sleep(retryGap)
				continue
			}
			pInfoCopy := pInfo
			res.PostPTPInfo = &pInfoCopy

			hr, herr := c.Health()
			if herr != nil {
				lastErr = fmt.Errorf("0x94F0 HEALTH after reload (attempt %d/%d): %w", attempt+1, retries, herr)
				time.Sleep(retryGap)
				continue
			}
			res.PostHealth = hr
			res.LiveModCRC32Hex = hr.ModPayloadCRC32Hex
			res.LiveProbeCRC32Hex = hr.ProbePayloadCRC32Hex

			switch targetID {
			case NKNOTATargetMod:
				if hr.ModPayloadCRC32 == info.ComputedCRC32 {
					res.ReloadVerified = true
					res.ElapsedMs = time.Since(t0).Milliseconds()
					return res, nil
				}
				lastErr = fmt.Errorf("live NKNMOD crc32=0x%08x != pushed 0x%08x (attempt %d/%d)",
					hr.ModPayloadCRC32, info.ComputedCRC32, attempt+1, retries)
			case NKNOTATargetProbe:
				if hr.ProbePayloadCRC32 == info.ComputedCRC32 {
					res.ReloadVerified = true
					res.ElapsedMs = time.Since(t0).Milliseconds()
					return res, nil
				}
				lastErr = fmt.Errorf("live NKNPROBE crc32=0x%08x != pushed 0x%08x (attempt %d/%d)",
					hr.ProbePayloadCRC32, info.ComputedCRC32, attempt+1, retries)
			case NKNOTATargetACM:
				// NKNACM.BIN is loaded on-demand via acm-enter; healthy INFO + Health confirms clean commit.
				res.ReloadVerified = true
				res.ElapsedMs = time.Since(t0).Milliseconds()
				return res, nil
			}
			time.Sleep(retryGap)
		}
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, fmt.Errorf("OTA committed but post-reload verification failed: %w", lastErr)
	}

	res.ElapsedMs = time.Since(t0).Milliseconds()
	return res, nil
}
