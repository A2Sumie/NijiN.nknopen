// SPDX-License-Identifier: Apache-2.0
// Clean-room host transport for Nikon Z 8 (v3.12) EL1 Debug & Forensics
// extensions over NKNPROBE.BIN native PTP (0x94F0 subcmds 0x0A..0x0C,
// 0x94F1 subcmd 0x09, READ_MEM NKNMEM_F_SKIP_UNMAPPED) and mailbox
// commands 25..28 fallback.
//
// Zero camera firmware bytes are included. All subcommand codes, flags, and
// wire struct layouts match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Frozen EL1 Debug & Forensics transport constants (firmware/nknmod/nknprobe_abi.h).
const (
	// 0x94F0 (NKNPTP_OP_IN) subcommands 0x0A..0x0C
	NKNPTPInPTWalk  uint32 = 0x0A
	NKNPTPInLiveCtx uint32 = 0x0B
	NKNPTPInVAProbe uint32 = 0x0C

	// 0x94F1 (NKNPTP_OP_OUT) subcommand 0x09
	NKNPTPOutMemDumpFile uint32 = 0x09

	// READ_MEM / MEM_DUMP_FILE flags (nknprobe_abi.h)
	NKNMemFlagSkipUnmapped uint32 = 1 << 6
	NKNMemFlagToScratch    uint32 = 1 << 7

	// Mailbox command opcodes 25..28 fallback (enum nknprobe_cmd in nknprobe_abi.h)
	NKNPrbCmdPTWalk      uint32 = 25 // arg0=flags, arg1=start_region_idx -> SCRATCH + mbox->payload
	NKNPrbCmdMemRead64   uint32 = 26 // arg0=va, arg1=len, arg2=flags -> payload or SCRATCH
	NKNPrbCmdMemDumpFile uint32 = 27 // arg0=sub_op(0..2), arg1=va, arg2=len, arg3=flags|(slot<<16)
	NKNPrbCmdLiveCtx     uint32 = 28 // arg0=mode(0=card,1=scratch), arg1=slot_char, arg2=flags -> nklc_hdr_t

	// Frozen wire struct sizes
	NKNProbeVAProbeSize    uint32 = 48
	NKNProbeDumpReqSize    uint32 = 32
	NKNProbeDumpStatusSize uint32 = 64

	// nknprb_dump_req / MEM_DUMP_FILE sub_op & state values (nknprobe_abi.h)
	NKNDumpOpStart      uint32 = 0
	NKNDumpOpStatus     uint32 = 1
	NKNDumpOpAbort      uint32 = 2
	NKNDumpMaxLen       uint64 = 0x40000000 // 1 GiB cap per segment

	NKNDumpStateIdle    uint32 = 0
	NKNDumpStateRunning uint32 = 1
	NKNDumpStateDone    uint32 = 2
	NKNDumpStateFailed  uint32 = 3
	NKNDumpStateAborted uint32 = 4
	NKNDumpStateError   uint32 = NKNDumpStateFailed
)

// ============================================================================
// 1. VA Probe (0x94F0 0x0C / Mailbox CMD 27, nknprb_va_probe_t 48 B LE)
// ============================================================================

// VAProbeResult matches nknprb_va_probe_t (48 bytes LE) byte-for-byte.
type VAProbeResult struct {
	VA             uint64 `json:"va"`
	VAHex          string `json:"va_hex"`
	Len            uint32 `json:"len"`
	MappedPages    uint32 `json:"mapped_pages"`
	UnmappedPages  uint32 `json:"unmapped_pages"`
	MAIRAttr       uint8  `json:"mair_attr"`
	AttrName       string `json:"attr_name"`
	IsDevice       bool   `json:"is_device"`
	IsWritable     bool   `json:"is_writable"`
	FST            uint8  `json:"fst"`
	FSTDesc        string `json:"fst_desc"`
	FirstPAREL1    uint64 `json:"first_par_el1"`
	FirstPARHex    string `json:"first_par_el1_hex"`
	PA             uint64 `json:"pa"`
	PAHex          string `json:"pa_hex"`
	FirstHoleVA    uint64 `json:"first_hole_va"`
	FirstHoleVAHex string `json:"first_hole_va_hex"`
	AllMapped      bool   `json:"all_mapped"`
	Source         string `json:"source,omitempty"`
}

// DescribePARFST decodes an ARMv8 AT S1E1R PAR_EL1.FST fault status code (6 bits).
func DescribePARFST(fst uint8) string {
	switch fst & 0x3F {
	case 0x00:
		return "OK"
	case 0x04:
		return "TranslationFault_L0"
	case 0x05:
		return "TranslationFault_L1"
	case 0x06:
		return "TranslationFault_L2"
	case 0x07:
		return "TranslationFault_L3"
	case 0x09:
		return "AccessFlagFault_L1"
	case 0x0A:
		return "AccessFlagFault_L2"
	case 0x0B:
		return "AccessFlagFault_L3"
	case 0x0D:
		return "PermissionFault_L1"
	case 0x0E:
		return "PermissionFault_L2"
	case 0x0F:
		return "PermissionFault_L3"
	case 0x10:
		return "SyncExternalAbort"
	default:
		return fmt.Sprintf("FST_0x%02x", fst)
	}
}

// EncodeVAProbe serializes a VAProbeResult to exact 48 B LE matching nknprb_va_probe_t.
func EncodeVAProbe(r *VAProbeResult) []byte {
	buf := make([]byte, NKNProbeVAProbeSize)
	if r == nil {
		return buf
	}
	le := binary.LittleEndian
	le.PutUint64(buf[0x00:0x08], r.VA)
	le.PutUint32(buf[0x08:0x0C], r.Len)
	le.PutUint32(buf[0x0C:0x10], r.MappedPages)
	le.PutUint32(buf[0x10:0x14], r.UnmappedPages)
	buf[0x14] = r.MAIRAttr
	if r.IsDevice {
		buf[0x15] = 1
	}
	if r.IsWritable {
		buf[0x16] = 1
	}
	buf[0x17] = r.FST
	le.PutUint64(buf[0x18:0x20], r.FirstPAREL1)
	le.PutUint64(buf[0x20:0x28], r.PA)
	le.PutUint64(buf[0x28:0x30], r.FirstHoleVA)
	return buf
}

// DecodeVAProbe parses a 48-byte nknprb_va_probe_t response.
func DecodeVAProbe(raw []byte) (*VAProbeResult, error) {
	if len(raw) < int(NKNProbeVAProbeSize) {
		return nil, fmt.Errorf("va_probe response too short: %dB < %dB", len(raw), NKNProbeVAProbeSize)
	}
	le := binary.LittleEndian
	va := le.Uint64(raw[0x00:0x08])
	mapped := le.Uint32(raw[0x0C:0x10])
	unmapped := le.Uint32(raw[0x10:0x14])
	mair := raw[0x14]
	fst := raw[0x17]
	par := le.Uint64(raw[0x18:0x20])
	pa := le.Uint64(raw[0x20:0x28])
	hole := le.Uint64(raw[0x28:0x30])

	return &VAProbeResult{
		VA:             va,
		VAHex:          fmt.Sprintf("0x%016x", va),
		Len:            le.Uint32(raw[0x08:0x0C]),
		MappedPages:    mapped,
		UnmappedPages:  unmapped,
		MAIRAttr:       mair,
		AttrName:       FormatMAIRAttr(mair),
		IsDevice:       raw[0x15] != 0,
		IsWritable:     raw[0x16] != 0,
		FST:            fst,
		FSTDesc:        DescribePARFST(fst),
		FirstPAREL1:    par,
		FirstPARHex:    fmt.Sprintf("0x%016x", par),
		PA:             pa,
		PAHex:          fmt.Sprintf("0x%016x", pa),
		FirstHoleVA:    hole,
		FirstHoleVAHex: fmt.Sprintf("0x%016x", hole),
		AllMapped:      mapped > 0 && unmapped == 0,
	}, nil
}

// PrintVAProbe renders a concise VA translation probe summary to w.
func PrintVAProbe(w io.Writer, r *VAProbeResult) {
	if w == nil || r == nil {
		return
	}
	verdict := "MAPPED"
	if r.MappedPages == 0 {
		verdict = "UNMAPPED"
	} else if r.UnmappedPages > 0 {
		verdict = "PARTIAL"
	}
	perm := "RO"
	if r.IsWritable {
		perm = "RW"
	}
	fmt.Fprintf(w, "Nikon Z 8 EL1 VA Probe [%s] %s (len=%d B / 0x%x)\n", verdict, r.VAHex, r.Len, r.Len)
	fmt.Fprintf(w, "  Pages      : mapped=%d unmapped=%d\n", r.MappedPages, r.UnmappedPages)
	fmt.Fprintf(w, "  PA / Attr  : PA=%s attr=0x%02x (%s) device=%v perm=%s\n",
		r.PAHex, r.MAIRAttr, r.AttrName, r.IsDevice, perm)
	fmt.Fprintf(w, "  PAR_EL1    : %s  FST=0x%02x (%s)\n", r.FirstPARHex, r.FST, r.FSTDesc)
	if r.UnmappedPages > 0 || r.FirstHoleVA != 0 {
		fmt.Fprintf(w, "  First Hole : %s\n", r.FirstHoleVAHex)
	}
}

// ============================================================================
// 2. Card Memory Dump (0x94F1 0x09 / Mailbox CMD 28, 32 B req / 64 B status)
// ============================================================================

// MemDumpFileReq matches nknprb_dump_req_t (32 bytes LE) byte-for-byte.
type MemDumpFileReq struct {
	Flags    uint32 `json:"flags"`
	SlotChar uint32 `json:"slot_char"`
	Fname    string `json:"fname"`
}

// MemDumpFileStatus matches nknprb_dump_status_t (64 bytes LE) byte-for-byte.
type MemDumpFileStatus struct {
	State         uint32 `json:"state"`
	StateName     string `json:"state_name"`
	LastRC        int32  `json:"last_rc"`
	VA            uint64 `json:"va"`
	VAHex         string `json:"va_hex"`
	TotalLen      uint64 `json:"total_len"`
	DoneLen       uint64 `json:"done_len"`
	FaultPages    uint32 `json:"fault_pages"`
	UnmappedPages uint32 `json:"unmapped_pages"`
	CRC32         uint32 `json:"crc32"`
	CRC32Hex      string `json:"crc32_hex"`
	ElapsedMs     uint32 `json:"elapsed_ms"`
	Path          string `json:"path"`
	Source        string `json:"source,omitempty"`
}

// DumpStateName returns a readable label for nknprb_dump_status_t.state.
func DumpStateName(st uint32) string {
	switch st {
	case NKNDumpStateIdle:
		return "IDLE"
	case NKNDumpStateRunning:
		return "RUNNING"
	case NKNDumpStateDone:
		return "DONE"
	case NKNDumpStateFailed:
		return "FAILED"
	case NKNDumpStateAborted:
		return "ABORTED"
	default:
		return fmt.Sprintf("STATE_%d", st)
	}
}

// EncodeMemDumpReq validates and serializes a MemDumpFileReq into exact 32 B LE.
func EncodeMemDumpReq(req MemDumpFileReq) ([]byte, error) {
	fn := strings.TrimSpace(req.Fname)
	if fn == "" {
		return nil, fmt.Errorf("dump64 requires a non-empty --fname (1..23 ASCII chars)")
	}
	if len(fn) > 23 {
		return nil, fmt.Errorf("dump64 --fname %q exceeds 23-byte wire limit", fn)
	}
	if strings.ContainsAny(fn, "/:") || strings.Contains(fn, "..") ||
		strings.HasPrefix(fn, "\\") || strings.HasSuffix(fn, "\\") ||
		strings.Count(fn, "\\") > 1 {
		return nil, fmt.Errorf("dump64 --fname %q must be a safe relative filename (optional 1-level SUB\\FILE)", fn)
	}
	buf := make([]byte, NKNProbeDumpReqSize)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], req.Flags)
	le.PutUint32(buf[0x04:0x08], req.SlotChar)
	copy(buf[0x08:0x20], []byte(fn))
	return buf, nil
}

// DecodeMemDumpReq parses a 32-byte nknprb_dump_req_t payload.
func DecodeMemDumpReq(raw []byte) (MemDumpFileReq, error) {
	if len(raw) < int(NKNProbeDumpReqSize) {
		return MemDumpFileReq{}, fmt.Errorf("dump_req too short: %dB < %dB", len(raw), NKNProbeDumpReqSize)
	}
	le := binary.LittleEndian
	return MemDumpFileReq{
		Flags:    le.Uint32(raw[0x00:0x04]),
		SlotChar: le.Uint32(raw[0x04:0x08]),
		Fname:    decodeCStrASCII(raw[0x08:0x20]),
	}, nil
}

// EncodeMemDumpStatus serializes a MemDumpFileStatus to exact 64 B LE.
func EncodeMemDumpStatus(st *MemDumpFileStatus) []byte {
	buf := make([]byte, NKNProbeDumpStatusSize)
	if st == nil {
		return buf
	}
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:0x04], st.State)
	le.PutUint32(buf[0x04:0x08], uint32(st.LastRC))
	le.PutUint64(buf[0x08:0x10], st.VA)
	le.PutUint64(buf[0x10:0x18], st.TotalLen)
	le.PutUint64(buf[0x18:0x20], st.DoneLen)
	le.PutUint32(buf[0x20:0x24], st.FaultPages)
	le.PutUint32(buf[0x24:0x28], st.UnmappedPages)
	le.PutUint32(buf[0x28:0x2C], st.CRC32)
	le.PutUint32(buf[0x2C:0x30], st.ElapsedMs)
	if st.Path != "" {
		pb := []byte(st.Path)
		if len(pb) > 15 {
			pb = pb[:15]
		}
		copy(buf[0x30:0x40], pb)
	}
	return buf
}

// DecodeMemDumpStatus parses a 64-byte nknprb_dump_status_t payload.
func DecodeMemDumpStatus(raw []byte) (*MemDumpFileStatus, error) {
	if len(raw) < int(NKNProbeDumpStatusSize) {
		return nil, fmt.Errorf("dump_status too short: %dB < %dB", len(raw), NKNProbeDumpStatusSize)
	}
	le := binary.LittleEndian
	st := le.Uint32(raw[0x00:0x04])
	va := le.Uint64(raw[0x08:0x10])
	crc := le.Uint32(raw[0x28:0x2C])
	return &MemDumpFileStatus{
		State:         st,
		StateName:     DumpStateName(st),
		LastRC:        int32(le.Uint32(raw[0x04:0x08])),
		VA:            va,
		VAHex:         fmt.Sprintf("0x%016x", va),
		TotalLen:      le.Uint64(raw[0x10:0x18]),
		DoneLen:       le.Uint64(raw[0x18:0x20]),
		FaultPages:    le.Uint32(raw[0x20:0x24]),
		UnmappedPages: le.Uint32(raw[0x24:0x28]),
		CRC32:         crc,
		CRC32Hex:      fmt.Sprintf("0x%08x", crc),
		ElapsedMs:     le.Uint32(raw[0x2C:0x30]),
		Path:          decodeCStrASCII(raw[0x30:0x40]),
	}, nil
}

// PrintMemDumpStatus renders a human-readable dump64 status summary to w.
func PrintMemDumpStatus(w io.Writer, st *MemDumpFileStatus) {
	if w == nil || st == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 Card Memory Dump [%s] (rc=%d, %dms)\n", st.StateName, st.LastRC, st.ElapsedMs)
	fmt.Fprintf(w, "  VA / Size  : %s  done=%d / %d B (%s)\n", st.VAHex, st.DoneLen, st.TotalLen, FormatPTSize(st.DoneLen))
	fmt.Fprintf(w, "  Path / CRC : %q  crc32=%s\n", st.Path, st.CRC32Hex)
	fmt.Fprintf(w, "  Pages      : fault_pages=%d unmapped_pages=%d\n", st.FaultPages, st.UnmappedPages)
}

// ============================================================================
// 3. ProbeClient Methods (Native PTP 0x94F0/0x94F1 + Mailbox CMD 25..28)
// ============================================================================

func (c *ProbeClient) readFallbackSpan(va uint64, total uint32) ([]byte, error) {
	if total == 0 {
		return nil, nil
	}
	if c.hasNativePTP() {
		return c.nativeReadMem(va, total)
	}
	const sliceMax uint32 = 16384
	out := make([]byte, 0, total)
	var off uint32
	for off < total {
		chunk := total - off
		if chunk > sliceMax {
			chunk = sliceMax
		}
		var part []byte
		if err := c.withMaint(func() error {
			var rerr error
			part, rerr = ReadRAM(c.sess, c.b, va+uint64(off), uint64(chunk), false)
			return rerr
		}); err != nil {
			return nil, err
		}
		out = append(out, part...)
		off += chunk
	}
	return out, nil
}

// PTWalk retrieves the live EL1 TTBR0_EL1 page-table map ("NPTW" v1) via
// zero-0xF001 0x94F0(0x0A, flags=0, off, len), falling back cleanly to mailbox
// CMD 25 (SCRATCH + mbox->payload) when native PTP is unavailable.
func (c *ProbeClient) PTWalk() (*PTWalkReport, error) {
	if c.hasNativePTP() {
		res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInPTWalk, 0, 0, 0))
		if err != nil {
			return nil, fmt.Errorf("0x94F0 PT_WALK transport: %w", err)
		}
		if !res.OK {
			return nil, fmt.Errorf("0x94F0 PT_WALK rejected: %s", res.String())
		}
		buf := append([]byte(nil), res.Data...)
		if len(buf) >= int(PTWalkHdrSize) {
			le := binary.LittleEndian
			hdrSz := le.Uint16(buf[0x06:0x08])
			regCnt := le.Uint32(buf[0x30:0x34])
			need := uint32(hdrSz) + regCnt*PTWalkRegSize
			for uint32(len(buf)) < need {
				rem := need - uint32(len(buf))
				if rem > NKNPTPMaxXfer {
					rem = NKNPTPMaxXfer
				}
				more, merr := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInPTWalk, 0, uint32(len(buf)), rem))
				if merr != nil || !more.OK || len(more.Data) == 0 {
					break
				}
				buf = append(buf, more.Data...)
			}
		}
		rep, derr := DecodePTWalk(buf)
		if derr != nil {
			return nil, derr
		}
		rep.Source = "live_native_ptp"
		return rep, nil
	}

	hdr, pay, err := c.Submit(NKNPrbCmdPTWalk, 0, [4]uint64{0, 0}, nil)
	if err != nil {
		return nil, fmt.Errorf("mailbox PT_WALK (CMD 25): %w", err)
	}
	raw := pay
	// ovl_dbg.c CMD 25 writes full NPTW to NKNPRB_SCRATCH_VA and copies <=118 regions inline
	// into mbox->payload, setting arg0 = total_bytes, arg1 = total_regs.
	if hdr.Arg0 > uint64(len(pay)) && hdr.Arg0 <= uint64(NKNProbeScratchSize) {
		raw, err = c.readFallbackSpan(NKNProbeScratchVA, uint32(hdr.Arg0))
		if err != nil {
			return nil, fmt.Errorf("read staged NPTW @ 0x%016x (%dB): %w", NKNProbeScratchVA, hdr.Arg0, err)
		}
	}
	rep, err := DecodePTWalk(raw)
	if err != nil {
		return nil, err
	}
	rep.Source = "live_mailbox"
	return rep, nil
}

// LiveCtxSnap captures and decodes a live NKLC v1 snapshot (LIVE_CTX.BIN) via
// zero-0xF001 0x94F0(0x0B, flags=0, off, len), with chunked pull if larger than
// one transfer and mailbox CMD 28 (mode=1 scratch) fallback when native PTP is unavailable.
func (c *ProbeClient) LiveCtxSnap() (*LiveCtxReport, error) {
	if c.hasNativePTP() {
		res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInLiveCtx, 0, 0, 0))
		if err != nil {
			return nil, fmt.Errorf("0x94F0 LIVE_CTX transport: %w", err)
		}
		if !res.OK {
			return nil, fmt.Errorf("0x94F0 LIVE_CTX rejected: %s", res.String())
		}
		buf := append([]byte(nil), res.Data...)
		hdr, herr := DecodeNKLCHeader(buf)
		if herr != nil {
			return nil, herr
		}
		for uint32(len(buf)) < hdr.TotalLen {
			rem := hdr.TotalLen - uint32(len(buf))
			if rem > NKNPTPMaxXfer {
				rem = NKNPTPMaxXfer
			}
			more, merr := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInLiveCtx, 0, uint32(len(buf)), rem))
			if merr != nil {
				return nil, fmt.Errorf("0x94F0 LIVE_CTX(off=0x%x) transport: %w", len(buf), merr)
			}
			if !more.OK || len(more.Data) == 0 {
				return nil, fmt.Errorf("0x94F0 LIVE_CTX(off=0x%x) short/rejected: %s", len(buf), more.String())
			}
			buf = append(buf, more.Data...)
		}
		rep, derr := DecodeLiveCtx(buf)
		if derr != nil {
			return nil, derr
		}
		rep.Source = "live_native_ptp"
		return rep, nil
	}

	// ovl_dbg.c CMD 28: arg0=1 (scratch mode), arg1=0, arg2=flags -> returns 64 B nklc_hdr_t
	// in payload, arg0=total_len, arg1=NKNPRB_SCRATCH_VA.
	hdr, pay, err := c.Submit(NKNPrbCmdLiveCtx, 0, [4]uint64{1, 0, 0}, nil)
	if err != nil {
		return nil, fmt.Errorf("mailbox LIVE_CTX (CMD 28): %w", err)
	}
	raw := pay
	totalLen := uint32(hdr.Arg0)
	scratchVA := hdr.Arg1
	if scratchVA == 0 {
		scratchVA = NKNProbeScratchVA
	}
	if totalLen >= uint32(NKLCHdrSize) && uint32(len(raw)) < totalLen {
		raw, err = c.readFallbackSpan(scratchVA, totalLen)
		if err != nil {
			return nil, fmt.Errorf("read staged NKLC @ 0x%016x (%dB): %w", scratchVA, totalLen, err)
		}
	}
	rep, err := DecodeLiveCtx(raw)
	if err != nil {
		return nil, err
	}
	rep.Source = "live_mailbox"
	return rep, nil
}

// VAProbe translates [va, va+length) via EL1 AT S1E1R using 0x94F0(0x0C),
// falling back to mailbox CMD 26 (MEM_READ64 PAR_EL1 capture) when native PTP is unavailable.
func (c *ProbeClient) VAProbe(va uint64, length uint32) (*VAProbeResult, error) {
	if length == 0 {
		length = 4096
	}
	if c.hasNativePTP() {
		res, err := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInVAProbe, uint32(va), uint32(va>>32), length))
		if err != nil {
			return nil, fmt.Errorf("0x94F0 VA_PROBE(0x%016x, %d) transport: %w", va, length, err)
		}
		if !res.OK {
			return nil, fmt.Errorf("0x94F0 VA_PROBE(0x%016x, %d) rejected: %s", va, length, res.String())
		}
		rep, derr := DecodeVAProbe(res.Data)
		if derr != nil {
			return nil, derr
		}
		rep.Source = "live_native_ptp"
		return rep, nil
	}

	probeLen := length
	if probeLen > NKNMemMaxChunk {
		probeLen = NKNMemMaxChunk
	}
	flags := NKNMemFlagSkipUnmapped
	if probeLen > NKNProbePayloadMax {
		flags |= NKNMemFlagToScratch
	}
	hdr, _, err := c.Submit(NKNPrbCmdMemRead64, 0, [4]uint64{va, uint64(probeLen), uint64(flags)}, nil)
	if err != nil {
		return nil, fmt.Errorf("mailbox VA_PROBE fallback via MEM_READ64 (CMD 26): %w", err)
	}
	par0 := hdr.Arg2
	unmapped := uint32(hdr.Arg3)
	startPage := va &^ 0xFFF
	endPage := (va + uint64(probeLen) - 1) &^ 0xFFF
	totalPages := uint32((endPage-startPage)/4096 + 1)
	mapped := uint32(0)
	if totalPages > unmapped {
		mapped = totalPages - unmapped
	}
	rep := &VAProbeResult{
		VA:             va,
		VAHex:          fmt.Sprintf("0x%016x", va),
		Len:            probeLen,
		MappedPages:    mapped,
		UnmappedPages:  unmapped,
		FirstPAREL1:    par0,
		FirstPARHex:    fmt.Sprintf("0x%016x", par0),
		AllMapped:      mapped > 0 && unmapped == 0,
		Source:         "live_mailbox",
	}
	if par0&1 == 0 {
		rep.MAIRAttr = uint8(par0 >> 56)
		rep.AttrName = FormatMAIRAttr(rep.MAIRAttr)
		rep.IsDevice = (rep.MAIRAttr & 0xF0) == 0
		rep.PA = (par0 & 0x0000FFFFFFFFF000) | (va & 0xFFF)
		rep.PAHex = fmt.Sprintf("0x%016x", rep.PA)
		rep.FSTDesc = "OK"
		rep.FirstHoleVAHex = "0x0000000000000000"
	} else {
		rep.FST = uint8((par0 >> 1) & 0x3F)
		rep.FSTDesc = DescribePARFST(rep.FST)
		rep.AttrName = FormatMAIRAttr(0)
		rep.PAHex = "0x0000000000000000"
		rep.FirstHoleVA = startPage
		rep.FirstHoleVAHex = fmt.Sprintf("0x%016x", startPage)
	}
	return rep, nil
}

// ProbeRead64 performs a fault-guarded 64-bit VA read supporting MMIO32, DCache
// clean+inv, and NKNMEM_F_SKIP_UNMAPPED (1<<6) via 0x94F0(0x01), falling back to
// mailbox CMD 26 (MEM_READ64) when native PTP is unavailable.
func (c *ProbeClient) ProbeRead64(va uint64, length uint32, flags uint32) (*MemReadResult, error) {
	if length == 0 {
		return nil, fmt.Errorf("read64 length must be >= 1")
	}
	if flags&NKNMemFlagMMIO32 != 0 && ((va&3) != 0 || (length&3) != 0) {
		return nil, fmt.Errorf("read64 --mmio32 requires 4-byte aligned VA (0x%016x) and length (%d)", va, length)
	}
	if c.hasNativePTP() {
		return c.NativeMemReadEx(va, length, flags)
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
		cmdFlags := flags
		useScratch := chunk > NKNProbePayloadMax
		if useScratch {
			cmdFlags |= NKNMemFlagToScratch
		}
		hdr, pay, err := c.Submit(NKNPrbCmdMemRead64, 0, [4]uint64{cur, uint64(chunk), uint64(cmdFlags)}, nil)
		if err != nil {
			if hdr.Status == NKNPrbErrFault || hdr.FaultESR != 0 {
				out.Faulted = true
				out.FaultESR = hdr.FaultESR
				out.FaultESRHex = fmt.Sprintf("0x%016x", hdr.FaultESR)
				out.FaultFAR = hdr.FaultFAR
				out.FaultFARHex = fmt.Sprintf("0x%016x", hdr.FaultFAR)
				out.Fault = makeFaultInfo(hdr.FaultESR, hdr.FaultFAR, hdr.FaultELR)
				return out, nil
			}
			return out, fmt.Errorf("mailbox MEM_READ64 (CMD 26, 0x%016x, %dB): %w", cur, chunk, err)
		}
		copied := uint32(hdr.Arg0)
		if copied > 0 {
			var part []byte
			if useScratch {
				part, err = c.readFallbackSpan(NKNProbeScratchVA, copied)
				if err != nil {
					return out, fmt.Errorf("read SCRATCH for MEM_READ64 @ 0x%016x: %w", cur, err)
				}
			} else {
				if int(copied) > len(pay) {
					copied = uint32(len(pay))
				}
				part = pay[:copied]
			}
			out.Data = append(out.Data, part...)
			out.BytesCopied = uint32(len(out.Data))
		}
		if hdr.Arg1 != 0 {
			out.Faulted = true
			out.FaultESR = hdr.FaultESR
			out.FaultESRHex = fmt.Sprintf("0x%016x", hdr.FaultESR)
			out.FaultFAR = hdr.FaultFAR
			out.FaultFARHex = fmt.Sprintf("0x%016x", hdr.FaultFAR)
			out.Fault = makeFaultInfo(hdr.FaultESR, hdr.FaultFAR, hdr.FaultELR)
			return out, nil
		}
		if copied < chunk {
			return out, fmt.Errorf("mailbox MEM_READ64 (CMD 26, 0x%016x) short read: got %dB want %dB", cur, copied, chunk)
		}
		off += copied
	}
	return out, nil
}

// MemDumpFileStatus queries the current 64 B nknprb_dump_status_t via mailbox
// CMD 27 (NKNPRB_DUMP_OP_STATUS=1; automatically uses single-trip 0x94F0 MBOX_EXEC
// when native PTP is active, or 0xF032/0xF033 mailbox fallback otherwise).
func (c *ProbeClient) MemDumpFileStatus() (*MemDumpFileStatus, error) {
	_, pay, err := c.Submit(NKNPrbCmdMemDumpFile, 0, [4]uint64{uint64(NKNDumpOpStatus)}, nil)
	if err != nil {
		return nil, fmt.Errorf("query MEM_DUMP_FILE status (CMD 27): %w", err)
	}
	st, err := DecodeMemDumpStatus(pay)
	if err != nil {
		return nil, err
	}
	if c.NativePTPActive() {
		st.Source = "live_native_ptp"
	} else {
		st.Source = "live_mailbox"
	}
	return st, nil
}

// MemDumpFile starts (and optionally waits for) a card-backed 64-bit VA dump
// via 0x94F1(0x09, sub_op=0, va_lo, va_hi, total_len) with mailbox CMD 27 fallback.
func (c *ProbeClient) MemDumpFile(va uint64, length uint64, req MemDumpFileReq, wait bool, pollInterval time.Duration) (*MemDumpFileStatus, error) {
	if length == 0 || length > NKNDumpMaxLen {
		return nil, fmt.Errorf("dump64 length must be in 1..%d B (1 GiB cap)", NKNDumpMaxLen)
	}
	if req.Flags&NKNMemFlagMMIO32 != 0 && ((va&3) != 0 || (length&3) != 0) {
		return nil, fmt.Errorf("dump64 --mmio32 requires 4-byte aligned VA and length")
	}
	reqBytes, err := EncodeMemDumpReq(req)
	if err != nil {
		return nil, err
	}

	var st *MemDumpFileStatus
	if c.hasNativePTP() {
		// ovl_ptp.c: p[0]=0x09, p[1]=sub_op(0=START), p[2]=va_lo, p[3]=va_hi, p[4]=total_len; data=32B dump_req
		res, xerr := c.sess.Exec(nknPTPOutCmd(c.b, reqBytes,
			NKNPTPOutMemDumpFile,
			NKNDumpOpStart,
			uint32(va), uint32(va>>32),
			uint32(length)))
		if xerr != nil {
			return nil, fmt.Errorf("0x94F1 MEM_DUMP_FILE transport: %w", xerr)
		}
		if !res.OK {
			return nil, fmt.Errorf("0x94F1 MEM_DUMP_FILE rejected: %s", res.String())
		}
		// Pull structured 64 B nknprb_dump_status_t from mbox payload populated by ovl_dbg_cmd.
		if pres, perr := c.sess.Exec(nknPTPInCmd(c.b, NKNPTPInReadMboxPayload)); perr == nil && pres.OK &&
			len(pres.Data) >= int(NKNProbeMboxHdrSize)+int(NKNProbeDumpStatusSize) {
			if decoded, derr := DecodeMemDumpStatus(pres.Data[NKNProbeMboxHdrSize : NKNProbeMboxHdrSize+NKNProbeDumpStatusSize]); derr == nil {
				st = decoded
				st.Source = "live_native_ptp"
			}
		}
		if st == nil {
			state := NKNDumpStateRunning
			if len(res.Params) >= 1 {
				state = res.Params[0]
			}
			var doneLen uint64
			if len(res.Params) >= 2 {
				doneLen = uint64(res.Params[1])
			}
			var crc uint32
			if len(res.Params) >= 3 {
				crc = res.Params[2]
			}
			st = &MemDumpFileStatus{
				State:     state,
				StateName: DumpStateName(state),
				VA:        va,
				VAHex:     fmt.Sprintf("0x%016x", va),
				TotalLen:  length,
				DoneLen:   doneLen,
				CRC32:     crc,
				CRC32Hex:  fmt.Sprintf("0x%08x", crc),
				Path:      req.Fname,
				Source:    "live_native_ptp",
			}
		}
	} else {
		// ovl_dbg.c CMD 27: arg0=sub_op(0=START), arg1=va, arg2=total_len, arg3=flags|(slot<<16), payload=ASCII fname
		arg3 := uint64(req.Flags&0xFFFF) | (uint64(req.SlotChar&0xFFFF) << 16)
		_, pay, serr := c.Submit(NKNPrbCmdMemDumpFile, 0,
			[4]uint64{uint64(NKNDumpOpStart), va, length, arg3},
			[]byte(strings.TrimSpace(req.Fname)))
		if serr != nil {
			return nil, fmt.Errorf("mailbox MEM_DUMP_FILE (CMD 27): %w", serr)
		}
		if len(pay) >= int(NKNProbeDumpStatusSize) {
			decoded, derr := DecodeMemDumpStatus(pay)
			if derr != nil {
				return nil, derr
			}
			st = decoded
			st.Source = "live_mailbox"
		} else {
			st = &MemDumpFileStatus{
				State:     NKNDumpStateDone,
				StateName: DumpStateName(NKNDumpStateDone),
				VA:        va,
				VAHex:     fmt.Sprintf("0x%016x", va),
				TotalLen:  length,
				DoneLen:   length,
				Path:      req.Fname,
				Source:    "live_mailbox",
			}
		}
	}

	if wait && st.State == NKNDumpStateRunning {
		if pollInterval <= 0 {
			pollInterval = 100 * time.Millisecond
		}
		deadline := time.Now().Add(60 * time.Second)
		for st.State == NKNDumpStateRunning {
			if !time.Now().Before(deadline) {
				return st, fmt.Errorf("dump64 timed out waiting for completion (done=%d/%d B)", st.DoneLen, st.TotalLen)
			}
			time.Sleep(pollInterval)
			next, qerr := c.MemDumpFileStatus()
			if qerr != nil {
				return st, qerr
			}
			st = next
		}
	}
	return st, nil
}

// ============================================================================
// 4. DiagBundle Enhancement Helper (pt_walk.json + live_ctx.bin + decoded)
// ============================================================================

// DiagBundleExtrasResult records optional Stage 4 debug artifacts captured into
// a diag-bundle directory when the active NKNPROBE.BIN supports 0x94F0 0x0A/0x0B.
type DiagBundleExtrasResult struct {
	PTWalkCaptured  bool
	PTWalkRegions   uint32
	LiveCtxCaptured bool
	LiveCtxSections uint16
	LiveCtxAlerts   int
}

// CaptureDiagBundleExtras attempts to capture pt_walk.json, live_ctx.bin, and
// live_ctx_decoded.txt into outDir, updating SUMMARY.txt and manifest.json when
// supported. Older probes without 0x94F0 0x0A/0x0B are skipped gracefully.
func (c *ProbeClient) CaptureDiagBundleExtras(outDir string, sum *DiagBundleSummary, progress io.Writer) DiagBundleExtrasResult {
	var res DiagBundleExtrasResult
	if sum == nil || strings.TrimSpace(outDir) == "" || !c.hasNativePTP() {
		return res
	}
	logStep := func(msg string) {
		if progress != nil {
			fmt.Fprintf(progress, "[diag-bundle] %s\n", msg)
		}
	}
	writeBytes := func(name string, data []byte) error {
		p := filepath.Join(outDir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		sum.Files = append(sum.Files, DiagBundleFile{Name: name, Bytes: int64(len(data))})
		return nil
	}

	var extraSummary bytes.Buffer

	// 1. Optional EL1 TTBR0 Page-Table Walk (0x94F0 0x0A)
	logStep("reading EL1 page-table walk NPTW (0x94F0 0x0A)...")
	if ptw, err := c.PTWalk(); err == nil && ptw != nil {
		if raw, merr := json.MarshalIndent(ptw, "", "  "); merr == nil {
			if werr := writeBytes("pt_walk.json", append(raw, '\n')); werr == nil {
				res.PTWalkCaptured = true
				res.PTWalkRegions = ptw.Header.RegionCount
				extraSummary.WriteByte('\n')
				PrintPTWalk(&extraSummary, ptw, PTWalkPrintOpts{})
			}
		}
	} else if err != nil {
		logStep(fmt.Sprintf("skipping pt_walk.json (probe unsupported or unavailable: %v)", err))
	}

	// 2. Optional Live Context Snapshot (0x94F0 0x0B)
	logStep("reading live context snapshot NKLC (0x94F0 0x0B)...")
	if lctx, err := c.LiveCtxSnap(); err == nil && lctx != nil {
		wroteBin := false
		if len(lctx.RawBytes) > 0 {
			if werr := writeBytes("live_ctx.bin", lctx.RawBytes); werr == nil {
				wroteBin = true
			}
		}
		var decBuf bytes.Buffer
		PrintLiveCtx(&decBuf, lctx, LiveCtxPrintOpts{})
		if werr := writeBytes("live_ctx_decoded.txt", decBuf.Bytes()); werr == nil || wroteBin {
			res.LiveCtxCaptured = true
			res.LiveCtxSections = lctx.Header.SectionCount
			res.LiveCtxAlerts = len(lctx.Alerts)
			fmt.Fprintf(&extraSummary, "\nLive Context Snapshot (NKLC v%d): sections=%d total=%dB alerts=%d (see live_ctx_decoded.txt)\n",
				lctx.Header.Version, lctx.Header.SectionCount, lctx.Header.TotalLen, len(lctx.Alerts))
		}
	} else if err != nil {
		logStep(fmt.Sprintf("skipping live_ctx.bin (probe unsupported or unavailable: %v)", err))
	}

	if !res.PTWalkCaptured && !res.LiveCtxCaptured {
		return res
	}

	// Append to SUMMARY.txt and refresh manifest.json cleanly.
	sumPath := filepath.Join(outDir, "SUMMARY.txt")
	if prev, err := os.ReadFile(sumPath); err == nil {
		updated := append(prev, extraSummary.Bytes()...)
		if os.WriteFile(sumPath, updated, 0o644) == nil {
			for i := range sum.Files {
				if sum.Files[i].Name == "SUMMARY.txt" {
					sum.Files[i].Bytes = int64(len(updated))
					break
				}
			}
		}
	}
	// Remove old manifest.json entry before re-marshaling so manifest.json stays accurate.
	filtered := make([]DiagBundleFile, 0, len(sum.Files))
	for _, f := range sum.Files {
		if f.Name != "manifest.json" {
			filtered = append(filtered, f)
		}
	}
	sum.Files = filtered
	if manifestRaw, err := json.MarshalIndent(sum, "", "  "); err == nil {
		manifestRaw = append(manifestRaw, '\n')
		if os.WriteFile(filepath.Join(outDir, "manifest.json"), manifestRaw, 0o644) == nil {
			sum.Files = append(sum.Files, DiagBundleFile{Name: "manifest.json", Bytes: int64(len(manifestRaw))})
		}
	}
	return res
}
