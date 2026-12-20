// SPDX-License-Identifier: Apache-2.0
// Complete, non-aliased Nikon Z 8 (v3.12) physical memory dump orchestrator
// driven by live EL1 TTBR0_EL1 page-table verification, NKNPROBE cooperative
// card dumping (CMD 27 / 0x94F1 0x09), and optional USB streaming pull.
package z8

import (
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FullDumpProfile selects the memory coverage tier for z8 probe fulldump.
type FullDumpProfile string

const (
	FullDumpCore  FullDumpProfile = "core"   // ~398 MiB: OCROM/OCSRAM + Boot/S3/S4/RODATA/SNOR + SUBP + RTOS + Linux + SZHeap
	FullDumpBankA FullDumpProfile = "bank-a" // ~1.12 GiB: Core + 722 MiB ISP/SZ_Info/CEVA/LV Bank A pool
	FullDumpFull  FullDumpProfile = "full"   // ~4.21 GiB: Bank A + 3.0 GiB Capture/RAW/Video Bank B DRAM (100% physical)
)

// FullDumpSegment describes one non-aliased physical Z 8 memory region.
type FullDumpSegment struct {
	Name   string `json:"name"`
	Fname  string `json:"fname"`
	VA     uint64 `json:"va"`
	VAHex  string `json:"va_hex"`
	PA     uint64 `json:"pa"`
	PAHex  string `json:"pa_hex"`
	Length uint64 `json:"length"`
	Tier   string `json:"tier"` // "core", "bank-a", "bank-b"
	Note   string `json:"note"`
}

// FullDumpSegmentResult records completion telemetry for one dumped segment.
type FullDumpSegmentResult struct {
	Segment       FullDumpSegment `json:"segment"`
	CardPath      string          `json:"card_path,omitempty"`
	LocalPath     string          `json:"local_path,omitempty"`
	BytesDone     uint64          `json:"bytes_done"`
	FaultPages    uint32          `json:"fault_pages"`
	UnmappedPages uint32          `json:"unmapped_pages"`
	CRC32         uint32          `json:"crc32"`
	CRC32Hex      string          `json:"crc32_hex"`
	ElapsedMs     uint32          `json:"elapsed_ms"`
	MBPerSec      float64         `json:"mb_per_sec"`
	Status        string          `json:"status"`
	Error         string          `json:"error,omitempty"`
}

// FullDumpOpts controls RunFullDump execution.
type FullDumpOpts struct {
	Profile   FullDumpProfile
	Dest      string // "card", "usb", or "both"
	SubDir    string // Card subfolder under X:\NKNMOD\DUMP\ (1..8 uppercase alnum, e.g. "F261214")
	SlotChar  uint32 // 'A', 'B', or 0=auto
	OutDir    string // Local host output dir for manifest/ptwalk/LIVE_CTX/(pulled files)
	PullCore  bool   // With Dest=="card", also pull core metadata/small ROMs over USB
	Progress  io.Writer
}

// FullDumpManifest is written as manifest.json locally and to camera card.
type FullDumpManifest struct {
	Schema         string                  `json:"schema"`
	CapturedAt     string                  `json:"captured_at"`
	Profile        FullDumpProfile         `json:"profile"`
	Dest           string                  `json:"dest"`
	CardDir        string                  `json:"card_dir,omitempty"`
	ModBuild       string                  `json:"mod_build"`
	ProbeBuild     string                  `json:"probe_build"`
	StubBuild      string                  `json:"stub_build"`
	PTRegions      uint32                  `json:"pt_regions"`
	TotalBytes     uint64                  `json:"total_bytes"`
	DoneBytes      uint64                  `json:"done_bytes"`
	TotalElapsedMs int64                   `json:"total_elapsed_ms"`
	AvgMBPerSec    float64                 `json:"avg_mb_per_sec"`
	CrashesBefore  uint32                  `json:"crashes_before"`
	CrashesAfter   uint32                  `json:"crashes_after"`
	LiveCtxCRC32   string                  `json:"live_ctx_crc32,omitempty"`
	Segments       []FullDumpSegmentResult `json:"segments"`
	Passed         bool                    `json:"passed"`
}

// ParseFullDumpProfile normalizes a user-supplied profile string.
func ParseFullDumpProfile(s string) (FullDumpProfile, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "full", "all", "4gb":
		return FullDumpFull, nil
	case "bank-a", "banka", "1gb":
		return FullDumpBankA, nil
	case "core", "fast":
		return FullDumpCore, nil
	default:
		return "", fmt.Errorf("unknown fulldump profile %q (want core|bank-a|full)", s)
	}
}

// SanitizeFullDumpSubDir validates the 1..8 char FAT subfolder name under \NKNMOD\DUMP\.
func SanitizeFullDumpSubDir(s string) (string, error) {
	sub := strings.ToUpper(strings.TrimSpace(s))
	if sub == "" {
		return "FULL0001", nil
	}
	if len(sub) > 8 {
		return "", fmt.Errorf("fulldump --dir %q exceeds 8-char FAT folder limit", sub)
	}
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return "", fmt.Errorf("fulldump --dir %q contains invalid char %q (use A-Z, 0-9, _)", sub, c)
		}
	}
	return sub, nil
}

// BuildFullDumpPlan returns the exact non-aliased physical Z 8 memory segments for profile.
// Matches g_mem_regions[0..20] in firmware/nknmod/nknmod_main.c and real-silicon TTBR0_EL1.
func BuildFullDumpPlan(profile FullDumpProfile) []FullDumpSegment {
	all := []FullDumpSegment{
		{Name: "On-Chip BootROM", Fname: "OCROM.BIN", VA: 0x0008000000, PA: 0x0008000000, Length: 0x00010000, Tier: "core", Note: "64 KiB EL3 OCROM"},
		{Name: "On-Chip WorkSRAM", Fname: "OCSRAM.BIN", VA: 0x0008200000, PA: 0x0008200000, Length: 0x00020000, Tier: "core", Note: "128 KiB WorkSRAM"},
		{Name: "Loader SNOR", Fname: "LDR.BIN", VA: 0x0040000000, PA: 0x0040000000, Length: 0x00160000, Tier: "core", Note: "1.375 MiB BootFW (PTP R3)"},
		{Name: "SOLID + Stage3 + Cave0", Fname: "S3KRN.BIN", VA: 0x0040168000, PA: 0x0040168000, Length: 0x00098000, Tier: "core", Note: "608 KiB Kernel + ml_stub (PTP R3)"},
		{Name: "Stage-4 Code + Caves", Fname: "S4.BIN", VA: 0x0040200000, PA: 0x0A0F800000, Length: 0x01400000, Tier: "core", Note: "20 MiB Stage-4 .text + NKNMOD (PTP R2/R3)"},
		{Name: "Stage-4 PA Tail", Fname: "S4TAIL.BIN", VA: 0x0A10C00000, PA: 0x0A10C00000, Length: 0x00200000, Tier: "core", Note: "2 MiB SOLID/Stage-4 PA tail (PTP R2)"},
		{Name: "Stage-4 RODATA", Fname: "S4RO.BIN", VA: 0x0041600000, PA: 0x0041600000, Length: 0x03673000, Tier: "core", Note: "54.45 MiB RODATA/AI tables (PTP R3)"},
		{Name: "Stage-4 RODATA2", Fname: "S4RO2.BIN", VA: 0x0044F20000, PA: 0x0044F20000, Length: 0x00045000, Tier: "core", Note: "276 KiB extra RODATA (PTP R3)"},
		{Name: "SNOR User/Calib", Fname: "SNORUSR.BIN", VA: 0x0045980000, PA: 0x0045980000, Length: 0x02680000, Tier: "core", Note: "38.5 MiB SNOR User/Calib/RID (PTP R3)"},
		{Name: "Sub-Proc/DSP RAM", Fname: "SUBP.BIN", VA: 0x0A00000000, PA: 0x0A00000000, Length: 0x02800000, Tier: "core", Note: "40 MiB Sub-Proc/DSP/CEVA IPC (Norm-NC)"},
		{Name: "RTOS RAM + Stacks", Fname: "RAM.BIN", VA: 0x0E02800000, PA: 0x0A02800000, Length: 0x05000000, Tier: "core", Note: "80 MiB .data/.bss/PT/Stacks (hole-free WB)"},
		{Name: "Core3 Linux + AI", Fname: "LNX.BIN", VA: 0x0A07800000, PA: 0x0A07800000, Length: 0x08000000, Tier: "core", Note: "128 MiB Core3 Linux/YOLO/USB (NS=1)"},
		{Name: "Runtime / ISP Heap", Fname: "SZHEAP.BIN", VA: 0x0A10E00000, PA: 0x0A10E00000, Length: 0x02000000, Tier: "core", Note: "32 MiB Runtime/ISP Heap"},
		{Name: "ISP/SZ_Info/CEVA p0", Fname: "ISPA0.BIN", VA: 0x0A12E00000, PA: 0x0A12E00000, Length: 0x20000000, Tier: "bank-a", Note: "512 MiB Bank A ISP/SZ_Info/CEVA/LV (NC)"},
		{Name: "ISP/CEVA/LV p1", Fname: "ISPA1.BIN", VA: 0x0A32E00000, PA: 0x0A32E00000, Length: 0x0D200000, Tier: "bank-a", Note: "210 MiB Bank A ISP/CEVA/LV tail (NC)"},
		{Name: "Capture DRAM p0", Fname: "CAP0.BIN", VA: 0x0840000000, PA: 0x0840000000, Length: 0x20000000, Tier: "bank-b", Note: "512 MiB Bank B Capture/RAW/FB p0 (NC)"},
		{Name: "Capture DRAM p1", Fname: "CAP1.BIN", VA: 0x0860000000, PA: 0x0860000000, Length: 0x20000000, Tier: "bank-b", Note: "512 MiB Bank B Capture/RAW/FB p1 (NC)"},
		{Name: "Capture DRAM p2", Fname: "CAP2.BIN", VA: 0x0880000000, PA: 0x0880000000, Length: 0x20000000, Tier: "bank-b", Note: "512 MiB Bank B Capture/RAW/FB p2 (NC)"},
		{Name: "Capture DRAM p3", Fname: "CAP3.BIN", VA: 0x08A0000000, PA: 0x08A0000000, Length: 0x20000000, Tier: "bank-b", Note: "512 MiB Bank B Capture/RAW/FB p3 (NC)"},
		{Name: "Capture DRAM p4", Fname: "CAP4.BIN", VA: 0x08C0000000, PA: 0x08C0000000, Length: 0x20000000, Tier: "bank-b", Note: "512 MiB Bank B Capture/RAW/FB p4 (NC)"},
		{Name: "Capture DRAM p5", Fname: "CAP5.BIN", VA: 0x08E0000000, PA: 0x08E0000000, Length: 0x20000000, Tier: "bank-b", Note: "512 MiB Bank B Capture/RAW/FB p5 (NC)"},
	}
	out := make([]FullDumpSegment, 0, len(all))
	for _, s := range all {
		s.VAHex = fmt.Sprintf("0x%010x", s.VA)
		s.PAHex = fmt.Sprintf("0x%010x", s.PA)
		switch profile {
		case FullDumpCore:
			if s.Tier != "core" {
				continue
			}
		case FullDumpBankA:
			if s.Tier == "bank-b" {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

func fullDumpLog(w io.Writer, format string, args ...any) {
	if w != nil {
		fmt.Fprintf(w, format, args...)
	}
}

func fullDumpWriteFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

// RunFullDump captures live forensics metadata (PTWalk, Health, Audit, LIVE_CTX, NKCR)
// and dumps every planned physical Z 8 memory segment to camera CFexpress card and/or host USB.
func RunFullDump(cli *ProbeClient, opts FullDumpOpts) (*FullDumpManifest, error) {
	if cli == nil {
		return nil, fmt.Errorf("nil ProbeClient")
	}
	if opts.Profile == "" {
		opts.Profile = FullDumpFull
	}
	dest := strings.ToLower(strings.TrimSpace(opts.Dest))
	if dest == "" {
		dest = "card"
	}
	if dest != "card" && dest != "usb" && dest != "both" {
		return nil, fmt.Errorf("invalid --dest %q (want card|usb|both)", dest)
	}
	subDir, err := SanitizeFullDumpSubDir(opts.SubDir)
	if err != nil {
		return nil, err
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("mkdir %s: %w", opts.OutDir, err)
		}
	}

	tStart := time.Now()
	slotByte := byte('A')
	if opts.SlotChar == 'B' {
		slotByte = 'B'
	}

	m := &FullDumpManifest{
		Schema:     "nknopen.z8.fulldump.v1",
		CapturedAt: tStart.UTC().Format(time.RFC3339),
		Profile:    opts.Profile,
		Dest:       dest,
	}
	if dest == "card" || dest == "both" {
		m.CardDir = fmt.Sprintf("%c:\\NKNMOD\\DUMP\\%s", slotByte, subDir)
	}

	// 1. Live telemetry & pre-dump forensics bundle
	if h, herr := cli.Health(); herr == nil && h != nil {
		m.StubBuild = h.StubBuild
		m.ModBuild = h.ModBuild
		m.ProbeBuild = h.ProbeBuild
		if opts.OutDir != "" {
			if raw, _ := json.MarshalIndent(h, "", "  "); len(raw) > 0 {
				_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "health.json"), append(raw, '\n'))
			}
		}
	}
	if aud, aerr := cli.AuditPatches(); aerr == nil && aud != nil && opts.OutDir != "" {
		if raw, _ := json.MarshalIndent(aud, "", "  "); len(raw) > 0 {
			_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "audit.json"), append(raw, '\n'))
		}
	}
	if cr0, cerr := cli.ReadCrashRing(); cerr == nil && cr0 != nil {
		m.CrashesBefore = cr0.Header.WrSeq
	}
	if pt, perr := cli.PTWalk(); perr == nil && pt != nil {
		m.PTRegions = pt.Header.RegionCount
		if opts.OutDir != "" {
			if raw, _ := json.MarshalIndent(pt, "", "  "); len(raw) > 0 {
				_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "ptwalk.json"), append(raw, '\n'))
			}
			if len(pt.RawBytes) > 0 {
				_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "PTWALK.BIN"), pt.RawBytes)
			}
		}
	}
	var liveCtxRaw []byte
	if lc, lerr := cli.LiveCtxSnap(); lerr == nil && lc != nil {
		m.LiveCtxCRC32 = lc.Header.CRC32Hex
		liveCtxRaw = lc.RawBytes
		if opts.OutDir != "" {
			if len(lc.RawBytes) > 0 {
				_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "LIVE_CTX.BIN"), lc.RawBytes)
			}
			if raw, _ := json.MarshalIndent(lc, "", "  "); len(raw) > 0 {
				_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "live_ctx.json"), append(raw, '\n'))
			}
		}
	}

	plan := BuildFullDumpPlan(opts.Profile)
	for _, s := range plan {
		m.TotalBytes += s.Length
	}
	fullDumpLog(opts.Progress, "[fulldump] profile=%s dest=%s segments=%d total=%.2f MiB (mod=%s probe=%s pt_regions=%d)\n",
		opts.Profile, dest, len(plan), float64(m.TotalBytes)/1048576.0, m.ModBuild, m.ProbeBuild, m.PTRegions)

	allOK := true
	for idx, seg := range plan {
		sr := FullDumpSegmentResult{Segment: seg}
		tSeg := time.Now()

		if dest == "card" || dest == "both" {
			relName := subDir + "\\" + seg.Fname
			sr.CardPath = fmt.Sprintf("%c:\\NKNMOD\\DUMP\\%s", slotByte, relName)
			req := MemDumpFileReq{
				Flags:    NKNMemFlagSkipUnmapped,
				SlotChar: opts.SlotChar,
				Fname:    relName,
			}
			st, derr := cli.MemDumpFile(seg.VA, seg.Length, req, true, 100*time.Millisecond)
			if derr != nil {
				sr.Status = "FAIL"
				sr.Error = derr.Error()
				allOK = false
				m.Segments = append(m.Segments, sr)
				fullDumpLog(opts.Progress, "  [%2d/%2d] %-11s FAIL: %v\n", idx+1, len(plan), seg.Fname, derr)
				continue
			}
			sr.BytesDone = st.DoneLen
			sr.FaultPages = st.FaultPages
			sr.UnmappedPages = st.UnmappedPages
			sr.CRC32 = st.CRC32
			sr.CRC32Hex = st.CRC32Hex
			sr.ElapsedMs = st.ElapsedMs
			if sr.ElapsedMs == 0 {
				sr.ElapsedMs = uint32(time.Since(tSeg).Milliseconds())
			}
			if sr.ElapsedMs > 0 {
				sr.MBPerSec = (float64(sr.BytesDone) / 1048576.0) / (float64(sr.ElapsedMs) / 1000.0)
			}
			if st.State == NKNDumpStateDone && st.DoneLen == seg.Length {
				sr.Status = "OK"
				m.DoneBytes += sr.BytesDone
			} else {
				sr.Status = "FAIL"
				sr.Error = fmt.Sprintf("state=%s rc=%d done=%d/%d", st.StateName, st.LastRC, st.DoneLen, seg.Length)
				allOK = false
			}
			fullDumpLog(opts.Progress, "  [%2d/%2d] %-11s %7.2f MiB -> %5d ms (%5.1f MB/s) crc=%s flt=%d unmap=%d [%s]\n",
				idx+1, len(plan), seg.Fname, float64(sr.BytesDone)/1048576.0,
				sr.ElapsedMs, sr.MBPerSec, sr.CRC32Hex, sr.FaultPages, sr.UnmappedPages, sr.Status)

			shouldPull := (dest == "both" || (opts.PullCore && seg.Length <= 4*1024*1024)) && opts.OutDir != "" && sr.Status == "OK"
			if shouldPull {
				data, perr := cli.FSReadFile(sr.CardPath, nil)
				if perr != nil {
					sr.Error = fmt.Sprintf("usb pull failed: %v", perr)
					sr.Status = "PULL_FAIL"
					allOK = false
				} else {
					dst := filepath.Join(opts.OutDir, seg.Fname)
					if werr := fullDumpWriteFile(dst, data); werr != nil {
						sr.Error = fmt.Sprintf("local write failed: %v", werr)
						sr.Status = "WRITE_FAIL"
						allOK = false
					} else {
						sr.LocalPath = dst
					}
				}
			}
		} else {
			// dest == "usb": stream directly over 0x94F0 READ_MEM into local file
			if opts.OutDir == "" {
				return nil, fmt.Errorf("--dest usb requires --out-dir")
			}
			dst := filepath.Join(opts.OutDir, seg.Fname)
			f, ferr := os.Create(dst)
			if ferr != nil {
				sr.Status = "FAIL"
				sr.Error = ferr.Error()
				allOK = false
				m.Segments = append(m.Segments, sr)
				continue
			}
			h := crc32.NewIEEE()
			var off uint64
			var segErr error
			const step uint64 = 1024 * 1024 // 1 MiB outer calls (chunked at 32 KiB internally)
			for off < seg.Length {
				n := seg.Length - off
				if n > step {
					n = step
				}
				res, rerr := cli.ProbeRead64(seg.VA+off, uint32(n), NKNMemFlagSkipUnmapped)
				if rerr != nil {
					segErr = rerr
					break
				}
				if _, werr := f.Write(res.Data); werr != nil {
					segErr = werr
					break
				}
				_, _ = h.Write(res.Data)
				sr.BytesDone += uint64(len(res.Data))
				off += n
			}
			_ = f.Close()
			sr.ElapsedMs = uint32(time.Since(tSeg).Milliseconds())
			if sr.ElapsedMs > 0 {
				sr.MBPerSec = (float64(sr.BytesDone) / 1048576.0) / (float64(sr.ElapsedMs) / 1000.0)
			}
			sr.CRC32 = h.Sum32()
			sr.CRC32Hex = fmt.Sprintf("0x%08x", sr.CRC32)
			sr.LocalPath = dst
			if segErr != nil || sr.BytesDone != seg.Length {
				sr.Status = "FAIL"
				if segErr != nil {
					sr.Error = segErr.Error()
				}
				allOK = false
			} else {
				sr.Status = "OK"
				m.DoneBytes += sr.BytesDone
			}
			fullDumpLog(opts.Progress, "  [%2d/%2d] %-11s %7.2f MiB -> %5d ms (%5.1f MB/s) crc=%s [%s]\n",
				idx+1, len(plan), seg.Fname, float64(sr.BytesDone)/1048576.0,
				sr.ElapsedMs, sr.MBPerSec, sr.CRC32Hex, sr.Status)
		}
		m.Segments = append(m.Segments, sr)
	}

	if cr1, cerr := cli.ReadCrashRing(); cerr == nil && cr1 != nil {
		m.CrashesAfter = cr1.Header.WrSeq
		if cr1.Header.WrSeq > m.CrashesBefore {
			allOK = false
		}
	}

	m.TotalElapsedMs = time.Since(tStart).Milliseconds()
	if m.TotalElapsedMs > 0 {
		m.AvgMBPerSec = (float64(m.DoneBytes) / 1048576.0) / (float64(m.TotalElapsedMs) / 1000.0)
	}
	m.Passed = allOK && m.DoneBytes == m.TotalBytes

	manifestBytes, _ := json.MarshalIndent(m, "", "  ")
	manifestBytes = append(manifestBytes, '\n')
	if opts.OutDir != "" {
		_ = fullDumpWriteFile(filepath.Join(opts.OutDir, "manifest.json"), manifestBytes)
	}
	if (dest == "card" || dest == "both") && m.CardDir != "" {
		_ = cli.FSWriteFile(m.CardDir+"\\MANIFEST.JSON", manifestBytes, nil)
		if len(liveCtxRaw) > 0 {
			_ = cli.FSWriteFile(m.CardDir+"\\LIVE_CTX.BIN", liveCtxRaw, nil)
		}
	}
	return m, nil
}
