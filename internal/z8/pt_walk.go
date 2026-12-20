// SPDX-License-Identifier: Apache-2.0
// Clean-room decoder, encoder, and table formatter for Nikon Z 8 (v3.12)
// EL1 TTBR0_EL1 live page-table walk ("NPTW" v1, 64 B header + N x 32 B regions).
//
// Zero camera firmware bytes are included. All wire struct layouts and bitfields
// match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"

	"nknopen/internal/opcode"
)

// Frozen wire constants for "NPTW" v1 EL1 page-table walk.
const (
	PTWalkMagic   uint32 = 0x5754504E // "NPTW" LE
	PTWalkVersion uint16 = 1
	PTWalkHdrSize uint16 = 64
	PTWalkRegSize uint32 = 32

	// Header flags (nknprb_pt_hdr_t.flags)
	PTWalkHdrFlagTruncated uint16 = 1 << 0
	PTWalkHdrFlagMMUOff    uint16 = 1 << 1

	// Region flags (nknprb_pt_reg_t.flags)
	PTWFlagDevice   uint16 = 1 << 0
	PTWFlagWritable uint16 = 1 << 1
	PTWFlagExec     uint16 = 1 << 2
	PTWFlagNS       uint16 = 1 << 3
	PTWFlagPTPDeny  uint16 = 1 << 4

	// Default RTOS thread-stack fold range (304 guard-separated stacks).
	PTWalkStackFoldStart uint64 = 0x0000000A06C00000
	PTWalkStackFoldEnd   uint64 = 0x0000000A07000000
)

// PTWalkHeader matches nknprb_pt_hdr_t (64 bytes LE) byte-for-byte.
type PTWalkHeader struct {
	Magic       uint32 `json:"magic"`
	Version     uint16 `json:"version"`
	HdrSize     uint16 `json:"hdr_size"`
	TTBR0EL1    uint64 `json:"ttbr0_el1"`
	TTBR0Hex    string `json:"ttbr0_el1_hex"`
	TTBR1EL1    uint64 `json:"ttbr1_el1"`
	TTBR1Hex    string `json:"ttbr1_el1_hex"`
	TCREL1      uint64 `json:"tcr_el1"`
	TCRHex      string `json:"tcr_el1_hex"`
	MAIREL1     uint64 `json:"mair_el1"`
	MAIRHex     string `json:"mair_el1_hex"`
	SCTLREL1    uint64 `json:"sctlr_el1"`
	SCTLRHex    string `json:"sctlr_el1_hex"`
	RegionCount uint32 `json:"region_count"`
	PTPages     uint32 `json:"pt_pages"`
	LeafCount   uint32 `json:"leaf_count"`
	BadPACount  uint16 `json:"bad_pa_count"`
	Flags       uint16 `json:"flags"`
	Truncated   bool   `json:"truncated"`
	MMUOff      bool   `json:"mmu_off"`
}

// PTWalkRegion matches nknprb_pt_reg_t (32 bytes LE) byte-for-byte.
type PTWalkRegion struct {
	VAStart    uint64 `json:"va_start"`
	VAStartHex string `json:"va_start_hex"`
	VAEnd      uint64 `json:"va_end"`
	VAEndHex   string `json:"va_end_hex"`
	Size       uint64 `json:"size"`
	SizeHuman  string `json:"size_human"`
	PAStart    uint64 `json:"pa_start"`
	PAStartHex string `json:"pa_start_hex"`
	MAIRAttr   uint8  `json:"mair_attr"`
	AttrName   string `json:"attr_name"`
	AttrIdx    uint8  `json:"attr_idx"`
	AP         uint8  `json:"ap"`
	SH         uint8  `json:"sh"`
	MinLvl     uint8  `json:"min_lvl"`
	MaxLvl     uint8  `json:"max_lvl"`
	Levels     string `json:"levels"`
	Flags      uint16 `json:"flags"`
	IsDevice   bool   `json:"is_device"`
	Writable   bool   `json:"writable"`
	Exec       bool   `json:"exec"`
	NS         bool   `json:"ns"`
	PTPDeny    bool   `json:"ptp_deny"`
	Perm       string `json:"perm"`
	PTPStatus  string `json:"ptp_0xf032"`
}

// PTWalkReport holds a decoded NPTW v1 page-table map and its raw bytes.
type PTWalkReport struct {
	CapturedAt string         `json:"captured_at"`
	Source     string         `json:"source,omitempty"`
	Header     PTWalkHeader   `json:"header"`
	Regions    []PTWalkRegion `json:"regions"`
	RawBytes   []byte         `json:"-"`
}

// PTWalkPrintOpts controls human-readable formatting in PrintPTWalk.
type PTWalkPrintOpts struct {
	ShowStacks     bool
	PTPBlockedOnly bool
}

func mairNibbleType(n uint8) string {
	switch {
	case n == 0x4:
		return "NC"
	case (n >= 0x1 && n <= 0x3) || (n >= 0x8 && n <= 0xB):
		return "WT"
	case (n >= 0x5 && n <= 0x7) || (n >= 0xC && n <= 0xF):
		return "WB"
	default:
		return fmt.Sprintf("0x%x", n)
	}
}

// FormatMAIRAttr decodes an 8-bit AArch64 MAIR_EL1 Attr<n> byte into a concise label.
func FormatMAIRAttr(attr uint8) string {
	hi := attr >> 4
	lo := attr & 0x0F
	if hi == 0x0 {
		switch lo {
		case 0x0:
			return "Dev-nGnRnE"
		case 0x4:
			return "Dev-nGnRE"
		case 0x8:
			return "Dev-nGRE"
		case 0xC:
			return "Dev-GRE"
		default:
			return fmt.Sprintf("Dev-0x%02x", attr)
		}
	}
	ot := mairNibbleType(hi)
	it := mairNibbleType(lo)
	if ot == it {
		return "Norm-" + ot
	}
	return fmt.Sprintf("Norm-%s/%s", ot, it)
}

// FormatPTLevels formats [minLvl, maxLvl] as "L2" or "L2-L3".
func FormatPTLevels(minLvl, maxLvl uint8) string {
	if minLvl == maxLvl {
		return fmt.Sprintf("L%d", minLvl)
	}
	return fmt.Sprintf("L%d-L%d", minLvl, maxLvl)
}

// FormatPTSize renders a byte size cleanly in GiB / MiB / KiB / B.
func FormatPTSize(sz uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case sz >= gib && sz%gib == 0:
		return fmt.Sprintf("%d GiB", sz/gib)
	case sz >= mib && sz%mib == 0:
		return fmt.Sprintf("%d MiB", sz/mib)
	case sz >= mib:
		return fmt.Sprintf("%.2f MiB", float64(sz)/float64(mib))
	case sz >= kib && sz%kib == 0:
		return fmt.Sprintf("%d KiB", sz/kib)
	case sz >= kib:
		return fmt.Sprintf("%.1f KiB", float64(sz)/float64(kib))
	default:
		return fmt.Sprintf("%d B", sz)
	}
}

func formatPTWalkPTPStatus(vaStart, size uint64, ptpDeny bool) string {
	if !ptpDeny {
		return "ALLOW"
	}
	checkLen := uint32(0x1000)
	if size > 0 && size < uint64(checkLen) {
		checkLen = uint32(size)
	}
	if r := opcode.CheckZ8Denylist(vaStart, checkLen); r != nil {
		return fmt.Sprintf("DENY(R%d)", r.ID)
	}
	if size > 0x1000 {
		endCheck := vaStart + size - 1
		if r := opcode.CheckZ8Denylist(endCheck, 1); r != nil {
			return fmt.Sprintf("DENY(R%d)", r.ID)
		}
	}
	return "DENY"
}

// EncodePTWalk serializes a PTWalkReport into exact NPTW v1 wire bytes (64 B + N*32 B).
func EncodePTWalk(rep *PTWalkReport) []byte {
	if rep == nil {
		return nil
	}
	n := uint32(len(rep.Regions))
	hdrSz := rep.Header.HdrSize
	if hdrSz < PTWalkHdrSize {
		hdrSz = PTWalkHdrSize
	}
	buf := make([]byte, int(hdrSz)+int(n)*int(PTWalkRegSize))
	le := binary.LittleEndian

	magic := rep.Header.Magic
	if magic == 0 {
		magic = PTWalkMagic
	}
	ver := rep.Header.Version
	if ver == 0 {
		ver = PTWalkVersion
	}
	flags := rep.Header.Flags
	if rep.Header.Truncated {
		flags |= PTWalkHdrFlagTruncated
	}
	if rep.Header.MMUOff {
		flags |= PTWalkHdrFlagMMUOff
	}

	le.PutUint32(buf[0x00:0x04], magic)
	le.PutUint16(buf[0x04:0x06], ver)
	le.PutUint16(buf[0x06:0x08], hdrSz)
	le.PutUint64(buf[0x08:0x10], rep.Header.TTBR0EL1)
	le.PutUint64(buf[0x10:0x18], rep.Header.TTBR1EL1)
	le.PutUint64(buf[0x18:0x20], rep.Header.TCREL1)
	le.PutUint64(buf[0x20:0x28], rep.Header.MAIREL1)
	le.PutUint64(buf[0x28:0x30], rep.Header.SCTLREL1)
	le.PutUint32(buf[0x30:0x34], n)
	le.PutUint32(buf[0x34:0x38], rep.Header.PTPages)
	le.PutUint32(buf[0x38:0x3C], rep.Header.LeafCount)
	le.PutUint16(buf[0x3C:0x3E], rep.Header.BadPACount)
	le.PutUint16(buf[0x3E:0x40], flags)

	for i, r := range rep.Regions {
		off := int(hdrSz) + i*int(PTWalkRegSize)
		rf := r.Flags
		if r.IsDevice {
			rf |= PTWFlagDevice
		}
		if r.Writable {
			rf |= PTWFlagWritable
		}
		if r.Exec {
			rf |= PTWFlagExec
		}
		if r.NS {
			rf |= PTWFlagNS
		}
		if r.PTPDeny {
			rf |= PTWFlagPTPDeny
		}
		le.PutUint64(buf[off+0x00:off+0x08], r.VAStart)
		le.PutUint64(buf[off+0x08:off+0x10], r.Size)
		le.PutUint64(buf[off+0x10:off+0x18], r.PAStart)
		buf[off+0x18] = r.MAIRAttr
		buf[off+0x19] = r.AttrIdx
		buf[off+0x1A] = r.AP
		buf[off+0x1B] = r.SH
		buf[off+0x1C] = r.MinLvl
		buf[off+0x1D] = r.MaxLvl
		le.PutUint16(buf[off+0x1E:off+0x20], rf)
	}
	return buf
}

// DecodePTWalk parses an NPTW v1 page-table walk buffer (64 B header + region_count * 32 B).
func DecodePTWalk(raw []byte) (*PTWalkReport, error) {
	if len(raw) < int(PTWalkHdrSize) {
		return nil, fmt.Errorf("NPTW buffer too short: %dB < %dB", len(raw), PTWalkHdrSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != PTWalkMagic {
		return nil, fmt.Errorf("NPTW bad magic 0x%08x (want 0x%08x \"NPTW\")", magic, PTWalkMagic)
	}
	ver := le.Uint16(raw[0x04:0x06])
	if ver != PTWalkVersion {
		return nil, fmt.Errorf("NPTW unsupported version %d (want %d)", ver, PTWalkVersion)
	}
	hdrSz := le.Uint16(raw[0x06:0x08])
	if hdrSz < PTWalkHdrSize {
		return nil, fmt.Errorf("NPTW invalid hdr_size %d (want >= %d)", hdrSz, PTWalkHdrSize)
	}
	ttbr0 := le.Uint64(raw[0x08:0x10])
	ttbr1 := le.Uint64(raw[0x10:0x18])
	tcr := le.Uint64(raw[0x18:0x20])
	mair := le.Uint64(raw[0x20:0x28])
	sctlr := le.Uint64(raw[0x28:0x30])
	regCount := le.Uint32(raw[0x30:0x34])
	flags := le.Uint16(raw[0x3E:0x40])

	need := uint64(hdrSz) + uint64(regCount)*uint64(PTWalkRegSize)
	if uint64(len(raw)) < need {
		return nil, fmt.Errorf("NPTW truncated: got %dB, need %dB for %d regions", len(raw), need, regCount)
	}

	hdr := PTWalkHeader{
		Magic:       magic,
		Version:     ver,
		HdrSize:     hdrSz,
		TTBR0EL1:    ttbr0,
		TTBR0Hex:    fmt.Sprintf("0x%016x", ttbr0),
		TTBR1EL1:    ttbr1,
		TTBR1Hex:    fmt.Sprintf("0x%016x", ttbr1),
		TCREL1:      tcr,
		TCRHex:      fmt.Sprintf("0x%016x", tcr),
		MAIREL1:     mair,
		MAIRHex:     fmt.Sprintf("0x%016x", mair),
		SCTLREL1:    sctlr,
		SCTLRHex:    fmt.Sprintf("0x%016x", sctlr),
		RegionCount: regCount,
		PTPages:     le.Uint32(raw[0x34:0x38]),
		LeafCount:   le.Uint32(raw[0x38:0x3C]),
		BadPACount:  le.Uint16(raw[0x3C:0x3E]),
		Flags:       flags,
		Truncated:   flags&PTWalkHdrFlagTruncated != 0,
		MMUOff:      flags&PTWalkHdrFlagMMUOff != 0,
	}

	regs := make([]PTWalkRegion, 0, regCount)
	for i := uint32(0); i < regCount; i++ {
		off := int(hdrSz) + int(i)*int(PTWalkRegSize)
		va := le.Uint64(raw[off+0x00 : off+0x08])
		sz := le.Uint64(raw[off+0x08 : off+0x10])
		pa := le.Uint64(raw[off+0x10 : off+0x18])
		mairAttr := raw[off+0x18]
		attrIdx := raw[off+0x19]
		ap := raw[off+0x1A]
		sh := raw[off+0x1B]
		minLvl := raw[off+0x1C]
		maxLvl := raw[off+0x1D]
		rf := le.Uint16(raw[off+0x1E : off+0x20])

		vaEnd := va + sz
		writable := rf&PTWFlagWritable != 0
		perm := "RO"
		if writable {
			perm = "RW"
		}
		ptpDeny := rf&PTWFlagPTPDeny != 0

		regs = append(regs, PTWalkRegion{
			VAStart:    va,
			VAStartHex: fmt.Sprintf("0x%010x", va),
			VAEnd:      vaEnd,
			VAEndHex:   fmt.Sprintf("0x%010x", vaEnd),
			Size:       sz,
			SizeHuman:  FormatPTSize(sz),
			PAStart:    pa,
			PAStartHex: fmt.Sprintf("0x%010x", pa),
			MAIRAttr:   mairAttr,
			AttrName:   FormatMAIRAttr(mairAttr),
			AttrIdx:    attrIdx,
			AP:         ap,
			SH:         sh,
			MinLvl:     minLvl,
			MaxLvl:     maxLvl,
			Levels:     FormatPTLevels(minLvl, maxLvl),
			Flags:      rf,
			IsDevice:   rf&PTWFlagDevice != 0,
			Writable:   writable,
			Exec:       rf&PTWFlagExec != 0,
			NS:         rf&PTWFlagNS != 0,
			PTPDeny:    ptpDeny,
			Perm:       perm,
			PTPStatus:  formatPTWalkPTPStatus(va, sz, ptpDeny),
		})
	}

	return &PTWalkReport{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Header:     hdr,
		Regions:    regs,
		RawBytes:   append([]byte(nil), raw[:need]...),
	}, nil
}

func isFoldableStackRegion(r PTWalkRegion) bool {
	if r.Size == 0 {
		return false
	}
	return r.VAStart >= PTWalkStackFoldStart && r.VAEnd <= PTWalkStackFoldEnd
}

func formatTGRegDesc(tg0 uint64) string {
	switch tg0 {
	case 0:
		return "4KiB"
	case 1:
		return "64KiB"
	case 2:
		return "16KiB"
	default:
		return fmt.Sprintf("tg%d", tg0)
	}
}

// PrintPTWalk renders a formatted EL1 MMU page-table region table to w.
func PrintPTWalk(w io.Writer, rep *PTWalkReport, opts PTWalkPrintOpts) {
	if w == nil || rep == nil {
		return
	}
	h := rep.Header
	src := rep.Source
	if src == "" {
		src = "NPTW"
	}
	var hdrFlags []string
	if h.Truncated {
		hdrFlags = append(hdrFlags, "TRUNCATED")
	}
	if h.MMUOff {
		hdrFlags = append(hdrFlags, "MMU_OFF")
	}
	flagNote := "OK"
	if len(hdrFlags) > 0 {
		flagNote = strings.Join(hdrFlags, "|")
	}

	t0sz := h.TCREL1 & 0x3F
	tg0 := (h.TCREL1 >> 14) & 0x3
	ips := (h.TCREL1 >> 32) & 0x7
	sctlrM := h.SCTLREL1 & 1
	sctlrC := (h.SCTLREL1 >> 2) & 1
	sctlrI := (h.SCTLREL1 >> 12) & 1

	fmt.Fprintf(w, "Nikon Z 8 EL1 TTBR0 Page-Table Walk (NPTW v%d, %s, status=%s)\n", h.Version, src, flagNote)
	fmt.Fprintf(w, "  TTBR0_EL1 : %s   TTBR1_EL1 : %s\n", h.TTBR0Hex, h.TTBR1Hex)
	fmt.Fprintf(w, "  TCR_EL1   : %s (T0SZ=%d VA=%db TG0=%s IPS=%d)\n",
		h.TCRHex, t0sz, 64-t0sz, formatTGRegDesc(tg0), ips)
	fmt.Fprintf(w, "  MAIR_EL1  : %s   SCTLR_EL1 : %s (M=%d C=%d I=%d)\n",
		h.MAIRHex, h.SCTLRHex, sctlrM, sctlrC, sctlrI)
	fmt.Fprintf(w, "  Summary   : regions=%d pt_pages=%d leaves=%d bad_pa=%d\n",
		h.RegionCount, h.PTPages, h.LeafCount, h.BadPACount)

	// Filter regions first if --ptp-blocked-only is set.
	filtered := make([]PTWalkRegion, 0, len(rep.Regions))
	var totalBytes uint64
	var blockedCount, devCount int
	for _, r := range rep.Regions {
		totalBytes += r.Size
		if r.PTPDeny {
			blockedCount++
		}
		if r.IsDevice {
			devCount++
		}
		if opts.PTPBlockedOnly && !r.PTPDeny {
			continue
		}
		filtered = append(filtered, r)
	}

	if len(filtered) == 0 {
		if opts.PTPBlockedOnly {
			fmt.Fprintln(w, "  (0 PTP-0xF032 blocked regions)")
		} else {
			fmt.Fprintln(w, "  (0 mapped regions)")
		}
		return
	}

	fmt.Fprintf(w, "  %-12s %-12s %10s  %-12s %-11s %-4s %-2s %-2s %-5s %-10s\n",
		"VA_START", "VA_END", "SIZE", "PA_START", "ATTR", "PERM", "X", "NS", "LVLS", "PTP-0xF032")

	var stackFolded int
	var stackFoldBytes uint64
	var stackFoldFirst, stackFoldLast uint64
	flushStackFold := func() {
		if stackFolded == 0 {
			return
		}
		fmt.Fprintf(w, "  0x%010x 0x%010x %10s  [folded %d RTOS stack regions; pass --show-stacks to expand]\n",
			stackFoldFirst, stackFoldLast, FormatPTSize(stackFoldBytes), stackFolded)
		stackFolded = 0
		stackFoldBytes = 0
		stackFoldFirst = 0
		stackFoldLast = 0
	}

	for _, r := range filtered {
		if !opts.ShowStacks && isFoldableStackRegion(r) {
			if stackFolded == 0 {
				stackFoldFirst = r.VAStart
			}
			stackFoldLast = r.VAEnd
			stackFolded++
			stackFoldBytes += r.Size
			continue
		}
		flushStackFold()
		xStr := "-"
		if r.Exec {
			xStr = "X"
		}
		nsStr := "-"
		if r.NS {
			nsStr = "NS"
		}
		fmt.Fprintf(w, "  %-12s %-12s %10s  %-12s %-11s %-4s %-2s %-2s %-5s %-10s\n",
			r.VAStartHex, r.VAEndHex, r.SizeHuman, r.PAStartHex,
			r.AttrName, r.Perm, xStr, nsStr, r.Levels, r.PTPStatus)
	}
	flushStackFold()

	fmt.Fprintf(w, "  Totals    : mapped=%s device_regions=%d ptp_blocked=%d",
		FormatPTSize(totalBytes), devCount, blockedCount)
	if opts.PTPBlockedOnly {
		fmt.Fprintf(w, " (filter=ptp-blocked-only, shown=%d)", len(filtered))
	}
	fmt.Fprintln(w)
}
