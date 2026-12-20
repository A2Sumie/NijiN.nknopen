// SPDX-License-Identifier: Apache-2.0
// Safe accessible-region dumper for Nikon Z8 v3.12 over 0x94FF service areas
// and 0xF032 bounded 64-bit reads, strictly skipping all 5 0x40800918 blackholes
// and all unmapped EL1 MMU holes.
package z8

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/opcode"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// DumpScope selects how wide the accessible-region dump runs.
type DumpScope string

const (
	DumpScopeAreas   DumpScope = "areas"    // All accessible 0x94FF SNOR/NVRAM/EX2070/service records (~11.5 MiB)
	DumpScopeCore    DumpScope = "core"     // areas + OCROM (64KiB) + OCSRAM (128KiB) + SOLID .data (skipping Rule 1) + DGO state (~14.6 MiB)
	DumpScopeBSS     DumpScope = "bss"      // core + SOLID .bss (~32.5MiB, auto-skipping dynamic Rule 5 RID 0x08 mirror) (~47.1 MiB)
	DumpScopeFullRAM DumpScope = "full-ram" // bss + all non-buffer, non-blackhole system RAM (Low DSP, EL1 page tables, 4 core stacks, 304 RTOS stacks, SOLID pools/heap, Core-3 Linux 120MiB, OS_COM) (~260 MiB)
)

// DumpAreaSpec defines one 0x94FF service-area readout.
type DumpAreaSpec struct {
	Name      string
	FileName  string
	Subcode   uint32
	Flags     uint32
	MaxSize   uint32
	ChunkSize uint32
	Note      string
}

// AccessibleServiceAreas enumerates every read-only Z8 v3.12 0x94FF service/calibration area.
var AccessibleServiceAreas = []DumpAreaSpec{
	{Name: "RID_12_Adjust_Info", FileName: "area_f021_rid12_adjust_info.bin", Subcode: 0xf021, Flags: 0, MaxSize: 0x1fffc, ChunkSize: 0x8000, Note: "RID 0x12 Adjust_Info (SNOR 0x462e0000)"},
	{Name: "RID_3C_SZ_Factory", FileName: "area_f025_rid3c_sz_factory.bin", Subcode: 0xf025, Flags: 0, MaxSize: 0x9fffc, ChunkSize: 0x8000, Note: "RID 0x3C Factory/SZ Calib (SNOR 0x46300000)"},
	{Name: "RID_5C_Mux0", FileName: "area_f029_mux0_rid5c.bin", Subcode: 0xf029, Flags: 0, MaxSize: 0xf2000, ChunkSize: 0x8000, Note: "Large RID Mux bank 0 (RID 0x5C)"},
	{Name: "RID_52_Mux1", FileName: "area_f029_mux1_rid52.bin", Subcode: 0xf029, Flags: 1, MaxSize: 0xd2000, ChunkSize: 0x8000, Note: "Large RID Mux bank 1 (RID 0x52)"},
	{Name: "RID_4D_Mux2", FileName: "area_f029_mux2_rid4d.bin", Subcode: 0xf029, Flags: 2, MaxSize: 0x13000, ChunkSize: 0x8000, Note: "Large RID Mux bank 2 (RID 0x4D)"},
	{Name: "RID_5B_Mux3_SZInfo", FileName: "area_f029_mux3_rid5b_szinfo.bin", Subcode: 0xf029, Flags: 3, MaxSize: 0x3cc000, ChunkSize: 0x8000, Note: "Large RID Mux bank 3 (RID 0x5B SZ_Info)"},
	{Name: "RID_0B_Mux4", FileName: "area_f029_mux4_rid0b.bin", Subcode: 0xf029, Flags: 4, MaxSize: 0x248000, ChunkSize: 0x8000, Note: "Large RID Mux bank 4 (RID 0x0B)"},
	{Name: "RID_0C_Mux5", FileName: "area_f029_mux5_rid0c.bin", Subcode: 0xf029, Flags: 5, MaxSize: 0x5ddb8, ChunkSize: 0x8000, Note: "Large RID Mux bank 5 (RID 0x0C)"},
	{Name: "RID_4A_Mux6", FileName: "area_f029_mux6_rid4a.bin", Subcode: 0xf029, Flags: 6, MaxSize: 0x8000, ChunkSize: 0x8000, Note: "Large RID Mux bank 6 (RID 0x4A)"},
	{Name: "RID_5A_Mux7", FileName: "area_f029_mux7_rid5a.bin", Subcode: 0xf029, Flags: 7, MaxSize: 0x1f5000, ChunkSize: 0x8000, Note: "Large RID Mux bank 7 (RID 0x5A)"},
	{Name: "RID_08_Model_Info", FileName: "area_f02d_rid08_model_info.bin", Subcode: 0xf02d, Flags: 0, MaxSize: 0x20000, ChunkSize: 0x8000, Note: "RID 0x08 Model_Info (bypasses Rule 5 DRAM block safely)"},
	{Name: "RID_0A_Process_Info", FileName: "area_f03a_rid0a_process_info.bin", Subcode: 0xf03a, Flags: 0, MaxSize: 0x20000, ChunkSize: 0x8000, Note: "RID 0x0A Process_Info (SNOR 0x45a80000)"},
	{Name: "RID_09_Maker_Option", FileName: "area_f03d_rid09_maker_option.bin", Subcode: 0xf03d, Flags: 0, MaxSize: 0x20000, ChunkSize: 0x8000, Note: "RID 0x09 Maker_Option (SNOR 0x45a60000)"},
	{Name: "RID_4E_Calib", FileName: "area_f05c_rid4e_calib.bin", Subcode: 0xf05c, Flags: 0, MaxSize: 0xee00, ChunkSize: 0x8000, Note: "RID 0x4E Calibration block (SNOR 0x46460000)"},
	{Name: "EX2070_EEPROM", FileName: "area_f044_ex2070_eeprom.bin", Subcode: 0xf044, Flags: 0, MaxSize: 0x2000, ChunkSize: 0x100, Note: "EX2070 Cortex-M4F EEPROM over IPC"},
}

// DumpRAMSegment defines one safe 0xF032 mapped memory span (never overlapping Rules 1..4 or MMU holes).
type DumpRAMSegment struct {
	Name      string
	FileName  string
	StartVA   uint64
	Length    uint64
	MinScope  DumpScope
	AllowSkip bool // true for segments that may contain dynamic Rule 5 (RID 0x08 mirror)
	Note      string
}

// SafeRAMSegments defines the verified accessible mapped RAM/ROM regions skipping Rules 1..4 & MMU holes.
var SafeRAMSegments = []DumpRAMSegment{
	{
		Name: "OCROM", FileName: "mem_ocrom_0x0008000000.bin",
		StartVA: 0x0008000000, Length: 0x00010000, MinScope: DumpScopeCore,
		Note: "SC2007 On-Chip Mask ROM (64 KiB, RO)",
	},
	{
		Name: "OCSRAM", FileName: "mem_ocsram_0x0008200000.bin",
		StartVA: 0x0008200000, Length: 0x00020000, MinScope: DumpScopeCore,
		Note: "SC2007 On-Chip SRAM (128 KiB, RW)",
	},
	{
		Name: "SOLID_DATA_P1", FileName: "mem_solid_data_p1_0x0a02808000.bin",
		StartVA: 0x0a02808000, Length: 0x002aa000, MinScope: DumpScopeCore,
		Note: "SOLID .data Part 1 [0x0a02808000..0x0a02ab1fff] (stops before Rule 1 0x0a02ab2000)",
	},
	{
		Name: "SOLID_DATA_P2", FileName: "mem_solid_data_p2_0x0a02ab5001.bin",
		StartVA: 0x0a02ab5001, Length: 0x0004494f, MinScope: DumpScopeCore,
		Note: "SOLID .data Part 2 [0x0a02ab5001..0x0a02af994f] (starts after Rule 1 0x0a02ab5000)",
	},
	{
		Name: "SOLID_BSS", FileName: "mem_solid_bss_0x0a02afb000.bin",
		StartVA: 0x0a02afb000, Length: 0x0208e000, MinScope: DumpScopeBSS, AllowSkip: true,
		Note: "SOLID .bss [0x0a02afb000..0x0a04b88fff] (auto-skips dynamic Rule 5 on r1=0x201D)",
	},
	{
		Name: "OS_COM_SHMEM", FileName: "mem_oscom_0x0a0f000000.bin",
		StartVA: 0x0a0f000000, Length: 0x00800000, MinScope: DumpScopeFullRAM, AllowSkip: true,
		Note: "OS_COM + share_mem [0x0a0f000000..0x0a0f7fffff] (stops before Rule 2 0x0a0f800000)",
	},
	{
		Name: "LPDDR4X_LOW_DSP", FileName: "mem_low_dsp_0x0a00000000.bin",
		StartVA: 0x0a00000000, Length: 0x02808000, MinScope: DumpScopeFullRAM, AllowSkip: true,
		Note: "LPDDR4X Low DSP/Shared Pool [0x0a00000000..0x0a02807fff]",
	},
	{
		Name: "EL1_PAGETABLES", FileName: "mem_el1_pagetables_0x0a04b8c000.bin",
		StartVA: 0x0a04b8c000, Length: 0x000c4000, MinScope: DumpScopeFullRAM, AllowSkip: false,
		Note: "SOLID EL1 L1/L2/L3 page table pool [0x0a04b8c000..0x0a04c4ffff] (RO; also drives dynamic thread-stack walk)",
	},
	{
		Name: "SOLID_CORE_STACK0", FileName: "mem_core_stack0_0x0a04c51000.bin",
		StartVA: 0x0a04c51000, Length: 0x00010000, MinScope: DumpScopeFullRAM, AllowSkip: false,
		Note: "Core 0 EL1/IRQ stack [0x0a04c51000..0x0a04c60fff] (64 KiB, skips 4K guard pages)",
	},
	{
		Name: "SOLID_CORE_STACK1", FileName: "mem_core_stack1_0x0a04c62000.bin",
		StartVA: 0x0a04c62000, Length: 0x00020000, MinScope: DumpScopeFullRAM, AllowSkip: false,
		Note: "Core 1 stack [0x0a04c62000..0x0a04c81fff] (128 KiB, skips 4K guard pages)",
	},
	{
		Name: "SOLID_CORE_STACK2", FileName: "mem_core_stack2_0x0a04c83000.bin",
		StartVA: 0x0a04c83000, Length: 0x00020000, MinScope: DumpScopeFullRAM, AllowSkip: false,
		Note: "Core 2 stack [0x0a04c83000..0x0a04ca2fff] (128 KiB, skips 4K guard pages)",
	},
	{
		Name: "SOLID_CORE_STACK3", FileName: "mem_core_stack3_0x0a04ca4000.bin",
		StartVA: 0x0a04ca4000, Length: 0x00010000, MinScope: DumpScopeFullRAM, AllowSkip: false,
		Note: "Core 3 stack [0x0a04ca4000..0x0a04cb3fff] (64 KiB, skips 4K guard pages)",
	},
	{
		Name: "SOLID_CACHED_POOL", FileName: "mem_solid_cached_pool_0x0a06a00000.bin",
		StartVA: 0x0a06a00000, Length: 0x00200000, MinScope: DumpScopeFullRAM, AllowSkip: true,
		Note: "SOLID cached system pool [0x0a06a00000..0x0a06bfffff] (2 MiB, Attr=3)",
	},
	{
		Name: "SOLID_PRE_LINUX", FileName: "mem_solid_pre_linux_0x0a07400000.bin",
		StartVA: 0x0a07400000, Length: 0x00400000, MinScope: DumpScopeFullRAM, AllowSkip: true,
		Note: "Pre-Linux SOLID cached RAM [0x0a07400000..0x0a077fffff] (4 MiB, Attr=3)",
	},
	{
		Name: "CORE3_LINUX_RAM", FileName: "mem_core3_linux_0x0a07800000.bin",
		StartVA: 0x0a07800000, Length: 0x07800000, MinScope: DumpScopeFullRAM, AllowSkip: true,
		Note: "Core-3 Linux full runtime RAM [0x0a07800000..0x0a0effffff] (120 MiB, DTB memory@A07800000)",
	},
	{
		Name: "SOLID_HEAP_POST_R2", FileName: "mem_solid_heap_post_r2_0x0a10c2b001.bin",
		StartVA: 0x0a10c2b001, Length: 0x021d4fff, MinScope: DumpScopeFullRAM, AllowSkip: true,
		Note: "Post-Rule2 SOLID cached heap [0x0a10c2b001..0x0a12dfffff] (33.83 MiB, stops before 722 MiB Attr=4 DMA buffer)",
	},
}

func scopeRank(s DumpScope) int {
	switch s {
	case DumpScopeAreas:
		return 1
	case DumpScopeCore:
		return 2
	case DumpScopeBSS:
		return 3
	case DumpScopeFullRAM:
		return 4
	default:
		return 2
	}
}

// SkippedHole records a blackhole interval skipped during accessible-region dumping.
type SkippedHole struct {
	StartVA string `json:"start_va"`
	EndVA   string `json:"end_va"`
	Bytes   uint64 `json:"bytes"`
	Reason  string `json:"reason"`
}

// DumpArtifact records one dumped file in dump_manifest.json.
type DumpArtifact struct {
	Name          string        `json:"name"`
	Kind          string        `json:"kind"`
	FileName      string        `json:"file_name"`
	AddressOrSub  string        `json:"address_or_subcode"`
	RequestedLen  uint64        `json:"requested_bytes"`
	ActualLen     uint64        `json:"actual_bytes"`
	SkippedBytes  uint64        `json:"skipped_bytes,omitempty"`
	SkippedHoles  []SkippedHole `json:"skipped_holes,omitempty"`
	Status        string        `json:"status"`
	ElapsedMs     int64         `json:"elapsed_ms"`
	ThroughputKBs float64       `json:"throughput_kbs"`
	Note          string        `json:"note,omitempty"`
}

// DumpManifest summarizes a completed safe accessible-region dump.
type DumpManifest struct {
	Target              string              `json:"target"`
	Scope               DumpScope           `json:"scope"`
	StartedAt           string              `json:"started_at"`
	FinishedAt          string              `json:"finished_at"`
	TotalElapsedSec     float64             `json:"total_elapsed_sec"`
	TotalBytesDumped    uint64              `json:"total_bytes_dumped"`
	TotalBlackholeBytes uint64              `json:"total_blackhole_bytes"`
	StaticBlackholes    []opcode.Z8AddrRule `json:"static_blackholes_skipped"`
	Artifacts           []DumpArtifact      `json:"artifacts"`
	Versions            map[string]string   `json:"versions,omitempty"`
	DGOSnapshot         *DGOSnapshot        `json:"dgo_snapshot,omitempty"`
	DGOSnapshotError    string              `json:"dgo_snapshot_error,omitempty"`
	Errors              []string            `json:"errors,omitempty"`
}

// DumpOptions configures DumpAccessibleRegions.
type DumpOptions struct {
	Scope         DumpScope
	OutDir        string
	SkipAreas     bool
	SkipRAM       bool
	Progress      io.Writer
	MaxSegLen     uint64           // optional cap per RAM segment (0 = full segment)
	ForceAddr     bool             // allow force-reading out-of-bounds/unverified ExtraSegments with advisory warning
	ExtraSegments []DumpRAMSegment // optional user-specified 0xF032 ranges appended to dump
}

// DumpAccessibleRegions executes a read-only accessible-region dump on an active
// maintenance-mode session, writing files and dump_manifest.json into opts.OutDir.
func DumpAccessibleRegions(sess transport.Session, b *cmds.Builder, opts DumpOptions) (*DumpManifest, error) {
	if opts.OutDir == "" {
		return nil, fmt.Errorf("output directory is required")
	}
	if opts.Scope == "" {
		opts.Scope = DumpScopeCore
	}
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return nil, err
	}
	logf := func(format string, args ...any) {
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, format, args...)
		}
	}

	tStart := time.Now()
	manifest := &DumpManifest{
		Target:           "Nikon Z 8 (EXPEED 7 / 0x94FF + 0xF032)",
		Scope:            opts.Scope,
		StartedAt:        tStart.UTC().Format(time.RFC3339),
		StaticBlackholes: opcode.Z8AddrDenylist,
		Versions:         map[string]string{},
	}

	// 1) Read all 9 0xF003 version slots + compact telemetry records.
	logf("[dump] Reading 0xF003 versions & service telemetry records...\n")
	fatalAbort := false
	for _, slot := range AllVersionSlots {
		res, err := sess.Exec(b.VersionRecord(slot.ID))
		if err != nil {
			msg := fmt.Sprintf("version slot %d (%s) transport error: %v", slot.ID, slot.Name, err)
			manifest.Errors = append(manifest.Errors, msg)
			logf("[dump] FATAL USB I/O error: %s (aborting remaining dump)\n", msg)
			fatalAbort = true
			break
		}
		if res.OK {
			manifest.Versions[fmt.Sprintf("slot_%02d_%s", slot.ID, slot.Name)] = cmds.DecodeVersionRecord(res.Data)
		}
	}
	type smallRec struct {
		name string
		file string
		cmd  cmds.Command
		note string
	}
	smallRecs := []smallRec{
		{"ErrorLog_0xF04C", "rec_f04c_errlog_60b.bin", b.ErrorLog("Z8"), "60B 5x12B service error log"},
		{"AssertLog_0xF04A", "rec_f04a_assertlog.bin", b.MemRead(0xf04a, 0x38, 0, 0), "56B RID 0x4A+0x4B internal assert/event log"},
		{"TempRaw_0xF271_0", "rec_f271_temp_raw.bin", b.MemRead(0xf271, 0, 0, 0), "40B raw ADC thermal sensors"},
		{"TempCal_0xF271_1", "rec_f271_temp_cal.bin", b.MemRead(0xf271, 1, 0, 0), "40B calibrated thermal sensors"},
		{"BattHist1_0xF050", "rec_f050_batt_hist1.bin", b.MemRead(0xf050, 0, 0, 0), "28B USB PD charge history bank 1"},
		{"BattHist2_0xF051", "rec_f051_batt_hist2.bin", b.MemRead(0xf051, 0, 0, 0), "28B USB PD charge history bank 2"},
		{"SmartBatt_0xF052", "rec_f052_smart_batt.bin", b.MemRead(0xf052, 0, 0, 0), "80B smart battery UTF-16 record"},
		{"ConfigFlag_0xF006", "rec_f006_rid4c_2b.bin", b.MemRead(0xf006, 0, 2, 0), "2B RID 0x4C read-only config"},
		{"WirelessReg_0xF008", "rec_f008_wireless_reg_1b.bin", b.MemRead(0xf008, 0, 1, 0), "1B wireless regulatory flag"},
		{"ShutterTotal_0xF046_8", "rec_f046_shutter_total.bin", b.ShutterTotal(), "4B shutter total u32 LE"},
	}
	for _, sr := range smallRecs {
		if fatalAbort {
			break
		}
		ts := time.Now()
		res, err := sess.Exec(sr.cmd)
		art := DumpArtifact{
			Name:         sr.name,
			Kind:         "service_record",
			FileName:     sr.file,
			AddressOrSub: fmt.Sprintf("0x%04x", sr.cmd.Wire.Params[0]),
			Note:         sr.note,
			ElapsedMs:    time.Since(ts).Milliseconds(),
		}
		if err != nil {
			art.Status = fmt.Sprintf("io_err: %v", err)
			manifest.Artifacts = append(manifest.Artifacts, art)
			msg := fmt.Sprintf("service record %s transport error: %v", sr.name, err)
			manifest.Errors = append(manifest.Errors, msg)
			logf("[dump] FATAL USB I/O error: %s (aborting remaining dump)\n", msg)
			fatalAbort = true
			break
		}
		if !DualLayerOK(res) {
			art.Status = fmt.Sprintf("skipped (%s)", res.String())
		} else {
			art.ActualLen = uint64(len(res.Data))
			art.RequestedLen = art.ActualLen
			art.Status = "ok"
			if err := os.WriteFile(filepath.Join(opts.OutDir, sr.file), res.Data, 0o644); err != nil {
				return nil, err
			}
			manifest.TotalBytesDumped += art.ActualLen
		}
		manifest.Artifacts = append(manifest.Artifacts, art)
	}

	// 2) Dump all accessible 0x94FF calibration / RID / EX2070 areas.
	if !fatalAbort && !opts.SkipAreas {
		for _, ar := range AccessibleServiceAreas {
			ts := time.Now()
			logf("[dump] Area %-22s (0x%04x flags=%d max=0x%x) ... ", ar.Name, ar.Subcode, ar.Flags, ar.MaxSize)
			data, status, ioErr := readAreaAdaptive(sess, b, ar)
			elapsed := time.Since(ts)
			art := DumpArtifact{
				Name:         ar.Name,
				Kind:         "service_area_94ff",
				FileName:     ar.FileName,
				AddressOrSub: fmt.Sprintf("0x%04x(p4=%d)", ar.Subcode, ar.Flags),
				RequestedLen: uint64(ar.MaxSize),
				ActualLen:    uint64(len(data)),
				Status:       status,
				ElapsedMs:    elapsed.Milliseconds(),
				Note:         ar.Note,
			}
			if elapsed.Seconds() > 0 && len(data) > 0 {
				art.ThroughputKBs = float64(len(data)) / 1024.0 / elapsed.Seconds()
			}
			if len(data) > 0 {
				if err := os.WriteFile(filepath.Join(opts.OutDir, ar.FileName), data, 0o644); err != nil {
					return nil, err
				}
				manifest.TotalBytesDumped += uint64(len(data))
			}
			logf("%d B (%s, %.1f KiB/s)\n", len(data), status, art.ThroughputKBs)
			manifest.Artifacts = append(manifest.Artifacts, art)
			if ioErr != nil {
				msg := fmt.Sprintf("area %s transport error: %v", ar.Name, ioErr)
				manifest.Errors = append(manifest.Errors, msg)
				logf("[dump] FATAL USB I/O error: %s (aborting remaining dump)\n", msg)
				fatalAbort = true
				break
			}
		}
	}

	// 3) Dump safe 0xF032 mapped ROM/SRAM/DRAM segments (skipping blackholes & unmapped holes).
	if !fatalAbort && (!opts.SkipRAM && scopeRank(opts.Scope) >= scopeRank(DumpScopeCore) || len(opts.ExtraSegments) > 0) {
		// Capture DGO live state snapshot first while everything is quiet.
		logf("[dump] Capturing DGO live state snapshot ... ")
		if snap, err := CaptureDGOSnapshot(sess, b); err != nil {
			manifest.DGOSnapshotError = err.Error()
			msg := fmt.Sprintf("CaptureDGOSnapshot failed: %v", err)
			manifest.Errors = append(manifest.Errors, msg)
			logf("FAILED: %v\n", err)
			if isTransportIOErr(err) {
				logf("[dump] FATAL USB I/O error during DGO snapshot (aborting remaining dump)\n")
				fatalAbort = true
			}
		} else {
			manifest.DGOSnapshot = snap
			if raw, err := json.MarshalIndent(snap, "", "  "); err == nil {
				_ = os.WriteFile(filepath.Join(opts.OutDir, "dgo_live_snapshot.json"), append(raw, '\n'), 0o644)
			}
			logf("ok (mode=%d slots=%d)\n", snap.CTX.ModeID, snap.ActiveSlotCount)
		}

		var segments []DumpRAMSegment
		if !opts.SkipRAM && scopeRank(opts.Scope) >= scopeRank(DumpScopeCore) {
			for _, seg := range SafeRAMSegments {
				if scopeRank(seg.MinScope) <= scopeRank(opts.Scope) {
					segments = append(segments, seg)
				}
			}
		}
		segments = append(segments, opts.ExtraSegments...)

		for _, seg := range segments {
			if fatalAbort {
				break
			}
			segLen := seg.Length
			if opts.MaxSegLen > 0 && segLen > opts.MaxSegLen {
				segLen = opts.MaxSegLen
			}
			forceSeg := false
			if err := CheckLiveSafeAccess(seg.StartVA, segLen, false, false); err != nil {
				if !opts.ForceAddr {
					return nil, fmt.Errorf("segment %s [0x%010x,+0x%x) blocked by safe bounds (%w); pass --force-addr to attempt anyway (may return 0x201d or cause camera abort/reboot)",
						seg.Name, seg.StartVA, segLen, err)
				}
				forceSeg = true
				logf("[dump] WARNING: --force-addr active for %s [0x%010x..0x%010x] (%v) — unmapped/OOB reads may return 0x201d or trigger AXI/EL1 abort & reboot\n",
					seg.Name, seg.StartVA, seg.StartVA+segLen-1, err)
			}
			ts := time.Now()
			logf("[dump] RAM  %-16s [0x%010x,+0x%x) (%d KiB) ... ", seg.Name, seg.StartVA, segLen, segLen/1024)
			outPath := filepath.Join(opts.OutDir, seg.FileName)
			dumped, skipped, holes, fatalIO, err := dumpRAMSegment(sess, b, seg.StartVA, segLen, seg.AllowSkip || forceSeg, forceSeg, outPath, logf)
			elapsed := time.Since(ts)
			art := DumpArtifact{
				Name:         seg.Name,
				Kind:         "mem_f032",
				FileName:     seg.FileName,
				AddressOrSub: fmt.Sprintf("0x%010x", seg.StartVA),
				RequestedLen: segLen,
				ActualLen:    dumped,
				SkippedBytes: skipped,
				SkippedHoles: holes,
				ElapsedMs:    elapsed.Milliseconds(),
				Note:         seg.Note,
			}
			if elapsed.Seconds() > 0 && dumped > 0 {
				art.ThroughputKBs = float64(dumped) / 1024.0 / elapsed.Seconds()
			}
			if err != nil {
				art.Status = fmt.Sprintf("err: %v", err)
				manifest.Errors = append(manifest.Errors, fmt.Sprintf("RAM %s (%d/%d B): %v", seg.Name, dumped, segLen, err))
			} else if segLen > 0 && dumped == 0 && skipped == 0 {
				art.Status = "err: 0 bytes dumped"
				manifest.Errors = append(manifest.Errors, fmt.Sprintf("RAM %s dumped 0/%d B", seg.Name, segLen))
			} else if skipped > 0 {
				art.Status = fmt.Sprintf("ok_skipped_%dB_blackhole", skipped)
			} else {
				art.Status = "ok"
			}
			manifest.TotalBytesDumped += dumped
			manifest.TotalBlackholeBytes += skipped
			logf("done %d B (skipped=%d B, %.1f KiB/s, %s)\n", dumped, skipped, art.ThroughputKBs, art.Status)
			manifest.Artifacts = append(manifest.Artifacts, art)
			if fatalIO {
				logf("[dump] FATAL USB I/O error on RAM %s (aborting remaining segments)\n", seg.Name)
				fatalAbort = true
				break
			}
			// After dumping EL1_PAGETABLES in full-ram mode (uncapped), walk the live page table
			// to dump all mapped RTOS thread stacks in 0x0a06c00000..0x0a06ffffff while skipping
			// every unmapped 4 KiB stack guard page automatically.
			if seg.Name == "EL1_PAGETABLES" && opts.Scope == DumpScopeFullRAM && opts.MaxSegLen == 0 && err == nil && dumped == seg.Length {
				if ptBytes, rerr := os.ReadFile(outPath); rerr == nil {
					spans := ExtractMappedL3Spans(ptBytes, seg.StartVA, 0x0a06c00000, 0x0a07000000)
					if len(spans) > 0 {
						artStacks, stackFatal := dumpMappedThreadStacks(sess, b, spans, 0x0a06c00000, opts.OutDir, logf)
						manifest.TotalBytesDumped += artStacks.ActualLen
						manifest.Artifacts = append(manifest.Artifacts, artStacks)
						if stackFatal {
							manifest.Errors = append(manifest.Errors, "RAM SOLID_THREAD_STACKS: fatal USB I/O error")
							fatalAbort = true
							break
						}
					}
				}
			}
		}
	}

	manifest.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	manifest.TotalElapsedSec = time.Since(tStart).Seconds()

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opts.OutDir, "dump_manifest.json"), append(raw, '\n'), 0o644); err != nil {
		return nil, err
	}
	if len(manifest.Errors) > 0 {
		return manifest, fmt.Errorf("safe dump finished with %d error(s): %s", len(manifest.Errors), manifest.Errors[0])
	}
	return manifest, nil
}

func isTransportIOErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return containsAny(s, "IOKit", "usb:", "kr=0x", "EOF", "broken pipe", "timeout", "desynced")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}

// readAreaAdaptive reads a 0x94FF area in chunks; if a tail chunk hits r1=0x201D
// (exact active RID shorter than MaxSize), it steps down chunk size to capture
// the exact readable tail cleanly instead of failing.
func readAreaAdaptive(sess transport.Session, b *cmds.Builder, ar DumpAreaSpec) ([]byte, string, error) {
	chunkMax := ar.ChunkSize
	if chunkMax == 0 || chunkMax > opcode.MaxAreaChunk {
		chunkMax = opcode.MaxAreaChunk
	}
	out := make([]byte, 0, ar.MaxSize)
	off := uint32(0)
	for off < ar.MaxSize {
		rem := ar.MaxSize - off
		chunk := chunkMax
		if rem < chunk {
			chunk = rem
		}
		res, err := sess.Exec(b.MemRead(ar.Subcode, off, chunk, ar.Flags))
		if err != nil {
			if len(out) > 0 {
				return out, fmt.Sprintf("partial_io_err@0x%x: %v", off, err), err
			}
			return nil, fmt.Sprintf("err: %v", err), err
		}
		if DualLayerOK(res) && len(res.Data) > 0 {
			out = append(out, res.Data...)
			off += uint32(len(res.Data))
			if uint32(len(res.Data)) < chunk {
				return out, "ok_eof", nil
			}
			continue
		}
		r1 := InnerR1(res)
		if res.Code == ptp.RCInvalidDevicePropValue || r1 == uint16(ptp.RCInvalidDevicePropValue) {
			// Binary-step down to capture exact readable end-of-area if aligned smaller.
			if chunk > 256 {
				chunkMax = chunk / 2
				continue
			}
			if len(out) > 0 {
				return out, fmt.Sprintf("ok_boundary@0x%x", off), nil
			}
			return nil, "unavailable(0x201d)", nil
		}
		if len(out) > 0 {
			return out, fmt.Sprintf("partial@0x%x(%s)", off, res.String()), nil
		}
		return nil, fmt.Sprintf("rejected(%s)", res.String()), nil
	}
	return out, "ok", nil
}

func dumpRAMSegment(
	sess transport.Session,
	b *cmds.Builder,
	startVA, length uint64,
	allowSkip bool,
	forceAddr bool,
	outPath string,
	logf func(string, ...any),
) (dumped uint64, skipped uint64, holes []SkippedHole, fatalIO bool, err error) {
	f, err := os.Create(outPath)
	if err != nil {
		return 0, 0, nil, false, err
	}
	defer f.Close()

	zeros := make([]byte, opcode.MaxAddrTransfer)
	var curHole *SkippedHole
	flushHole := func() {
		if curHole != nil {
			holes = append(holes, *curHole)
			curHole = nil
		}
	}

	lastReport := time.Now()
	for off := uint64(0); off < length; {
		rem := length - off
		chunk := uint32(opcode.MaxAddrTransfer)
		// Align subsequent reads to 4B if startVA was 1B-unaligned (e.g., 0x0a02ab5001).
		if off == 0 && (startVA&3) != 0 {
			alignHead := uint32(4 - (startVA & 3))
			if alignHead < chunk && uint64(alignHead) < rem {
				chunk = alignHead
			}
		}
		if rem < uint64(chunk) {
			chunk = uint32(rem)
		}
		va := startVA + off
		var readCmd cmds.Command
		if forceAddr {
			readCmd = b.AddrReadOpts(va, chunk, cmds.AddrOptions{AllowMMIO: true, Force: true})
		} else {
			readCmd = b.AddrRead(va, chunk)
		}
		res, xerr := sess.Exec(readCmd)
		if xerr != nil {
			flushHole()
			return dumped, skipped, holes, true, xerr
		}
		if DualLayerOK(res) && uint32(len(res.Data)) == chunk {
			flushHole()
			if _, werr := f.Write(res.Data); werr != nil {
				return dumped, skipped, holes, false, werr
			}
			dumped += uint64(chunk)
		} else if allowSkip && (res.Code == ptp.RCInvalidDevicePropValue || InnerR1(res) == uint16(ptp.RCInvalidDevicePropValue)) {
			// Hit dynamic Rule 5 (RID 0x08 DRAM mirror) -> zero-fill to preserve VA offset alignment and record hole!
			if _, werr := f.Write(zeros[:chunk]); werr != nil {
				return dumped, skipped, holes, false, werr
			}
			skipped += uint64(chunk)
			if curHole == nil {
				curHole = &SkippedHole{
					StartVA: fmt.Sprintf("0x%010x", va),
					EndVA:   fmt.Sprintf("0x%010x", va+uint64(chunk)-1),
					Bytes:   uint64(chunk),
					Reason:  "0x40800918 dynamic Rule 5 (r1=0x201D)",
				}
			} else {
				curHole.EndVA = fmt.Sprintf("0x%010x", va+uint64(chunk)-1)
				curHole.Bytes += uint64(chunk)
			}
		} else {
			flushHole()
			return dumped, skipped, holes, false, fmt.Errorf("0xf032 @ 0x%010x failed: %s (r1=0x%04x, data=%dB)", va, res.String(), InnerR1(res), len(res.Data))
		}
		off += uint64(chunk)
		if time.Since(lastReport) >= 5*time.Second && off < length {
			logf("\n    ... %d/%d KiB (%.0f%%)", off/1024, length/1024, float64(off)*100.0/float64(length))
			lastReport = time.Now()
		}
	}
	flushHole()
	return dumped, skipped, holes, false, nil
}

// MappedSpan represents one contiguous VA interval proven mapped by the live EL1 MMU page table.
type MappedSpan struct {
	StartVA uint64
	Length  uint64
}

// ExtractMappedL3Spans walks an AArch64 4 KiB-granule EL1 page-table pool dumped from ptBase
// and returns coalesced mapped L3 page intervals within [rangeStart, rangeEnd), automatically
// excluding every unmapped 4 KiB guard page.
func ExtractMappedL3Spans(ptData []byte, ptBase, rangeStart, rangeEnd uint64) []MappedSpan {
	readPage := func(pa uint64) ([]uint64, bool) {
		if pa < ptBase || pa-ptBase+4096 > uint64(len(ptData)) {
			return nil, false
		}
		off := int(pa - ptBase)
		ents := make([]uint64, 512)
		for i := 0; i < 512; i++ {
			ents[i] = binary.LittleEndian.Uint64(ptData[off+i*8 : off+(i+1)*8])
		}
		return ents, true
	}
	l1, ok := readPage(ptBase)
	if !ok {
		return nil
	}
	var pages []uint64
	i1Start := int(rangeStart >> 30)
	i1End := int((rangeEnd - 1) >> 30)
	if i1End >= 512 {
		i1End = 511
	}
	for i1 := i1Start; i1 <= i1End; i1++ {
		e1 := l1[i1]
		if (e1 & 3) != 3 {
			continue
		}
		l2, ok := readPage(e1 & 0x0000fffffffff000)
		if !ok {
			continue
		}
		va1 := uint64(i1) << 30
		for i2 := 0; i2 < 512; i2++ {
			va2 := va1 + (uint64(i2) << 21)
			if va2+(1<<21) <= rangeStart || va2 >= rangeEnd {
				continue
			}
			e2 := l2[i2]
			if (e2 & 3) != 3 {
				continue
			}
			l3, ok := readPage(e2 & 0x0000fffffffff000)
			if !ok {
				continue
			}
			for i3 := 0; i3 < 512; i3++ {
				if (l3[i3] & 3) != 3 {
					continue
				}
				va3 := va2 + (uint64(i3) << 12)
				if va3 >= rangeStart && va3+4096 <= rangeEnd {
					pages = append(pages, va3)
				}
			}
		}
	}
	if len(pages) == 0 {
		return nil
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i] < pages[j] })
	var spans []MappedSpan
	for _, p := range pages {
		if n := len(spans); n > 0 && spans[n-1].StartVA+spans[n-1].Length == p {
			spans[n-1].Length += 4096
		} else {
			spans = append(spans, MappedSpan{StartVA: p, Length: 4096})
		}
	}
	return spans
}

func dumpMappedThreadStacks(
	sess transport.Session,
	b *cmds.Builder,
	spans []MappedSpan,
	baseVA uint64,
	outDir string,
	logf func(string, ...any),
) (DumpArtifact, bool) {
	ts := time.Now()
	var endVA, mappedTotal uint64
	for _, sp := range spans {
		mappedTotal += sp.Length
		if sp.StartVA+sp.Length > endVA {
			endVA = sp.StartVA + sp.Length
		}
	}
	fileName := fmt.Sprintf("mem_solid_thread_stacks_0x%010x.bin", baseVA)
	art := DumpArtifact{
		Name:         "SOLID_THREAD_STACKS",
		Kind:         "mem_f032",
		FileName:     fileName,
		AddressOrSub: fmt.Sprintf("0x%010x", baseVA),
		RequestedLen: mappedTotal,
		Note:         fmt.Sprintf("%d EL1-verified RTOS thread stacks stitched VA-aligned (4K guard pages zero-filled)", len(spans)),
	}
	logf("[dump] RAM  %-16s [0x%010x..0x%010x] (%d stacks, %d KiB mapped) ... ",
		art.Name, baseVA, endVA-1, len(spans), mappedTotal/1024)

	buf := make([]byte, endVA-baseVA)
	var dumped uint64
	for _, sp := range spans {
		for off := uint64(0); off < sp.Length; {
			rem := sp.Length - off
			chunk := uint32(opcode.MaxAddrTransfer)
			if rem < uint64(chunk) {
				chunk = uint32(rem)
			}
			va := sp.StartVA + off
			res, xerr := sess.Exec(b.AddrRead(va, chunk))
			if xerr != nil {
				art.ActualLen = dumped
				art.ElapsedMs = time.Since(ts).Milliseconds()
				art.Status = fmt.Sprintf("io_err@0x%010x: %v", va, xerr)
				logf("FAILED: %v\n", xerr)
				return art, true
			}
			if !DualLayerOK(res) || uint32(len(res.Data)) != chunk {
				art.ActualLen = dumped
				art.ElapsedMs = time.Since(ts).Milliseconds()
				art.Status = fmt.Sprintf("err@0x%010x: %s", va, res.String())
				logf("FAILED: %s\n", res.String())
				return art, false
			}
			copy(buf[va-baseVA:va-baseVA+uint64(chunk)], res.Data)
			dumped += uint64(chunk)
			off += uint64(chunk)
		}
	}
	if werr := os.WriteFile(filepath.Join(outDir, fileName), buf, 0o644); werr != nil {
		art.ActualLen = dumped
		art.ElapsedMs = time.Since(ts).Milliseconds()
		art.Status = fmt.Sprintf("write_err: %v", werr)
		logf("FAILED: %v\n", werr)
		return art, false
	}
	elapsed := time.Since(ts)
	art.ActualLen = dumped
	art.ElapsedMs = elapsed.Milliseconds()
	if elapsed.Seconds() > 0 && dumped > 0 {
		art.ThroughputKBs = float64(dumped) / 1024.0 / elapsed.Seconds()
	}
	art.Status = "ok"
	logf("done %d B (%d stacks, %.1f KiB/s, ok)\n", dumped, len(spans), art.ThroughputKBs)
	return art, false
}
