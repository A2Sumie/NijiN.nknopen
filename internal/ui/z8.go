// SPDX-License-Identifier: Apache-2.0
// Interactive TUI page for Z8 v3.12 service mode, guarded accessible-region
// dumping, P0..P5 safety prep, DGO live probe/synthesis kernel, and discovered commands.
package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/fwunpack"
	"nknopen/internal/i18n"
	"nknopen/internal/z8"
)

func (u *UI) pageZ8Service() {
	for {
		u.say("\n--- Z8 Service / Memory / DGO / Discovered Commands ---  maint(0xf001)=%v", u.maintOpen)
		u.say(" 1) Toggle Service Maintenance Mode (0xf001 / 0xf002)")
		u.say(" 2) Safe Accessible-Region Dump (skipping 0x40800918 blackholes & MMU holes)")
		u.say(" 3) Run P0..P5 Safety Prep + Reversible 4B Canary (0x0a02984664)")
		u.say(" 4) DGO Live Telemetry Snapshot (CTX/SH/APP_LIVE/APP_SAVED/TgDebug/PGC/SLOTS)")
		u.say(" 5) DGO Isolated Secondary-CG Arm (Reversible + RollbackRecord) [DANGEROUS]")
		u.say(" 6) Rollback Saved Volatile DRAM Record (verifies 6 golden anchors)")
		u.say(" 7) DGO Synthesis Kernel Self-Verify (3 modes + 3:1 lattice + CRC fail-closed)")
		u.say(" 8) DGO Safe Hot-Execution Feasibility Matrix")
		u.say(" 9) Discovered Z8 Readouts (9-slot versions / battery history / thermal / events / props-ex)")
		u.say("10) Capture & Decode 0x9428 LiveView Ex Frame (1024B v2.1 header)")
		u.say("11) Browse Z8 0x94xx Service Subcode Catalog")
		u.say("12) Switch Z8 Destination Region (JP <-> CN only, 0xF006 / 0xF004) [DANGEROUS]")
		u.say("13) ml_stub Official Z8 v3.12 .bin Patcher (Inspect / Patch / Verify / Revert)")
		u.say("14) Wave-4 Card Stage & Verify (NKNMOD + NKNEXT incl. SUBJEYE.NKX)")
		u.say("15) Lens & E->Z Adapter Developer Debug Suite (Telemetry + Gate 6G-3 AF-Servo Bench)")
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask("Z8") {
		case "0", "":
			return
		case "1":
			u.toggleMaint()
		case "2":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			scopeStr := u.ask("Scope (areas|core|bss|full-ram) [core]")
			if scopeStr == "" {
				scopeStr = "core"
			}
			outDir := u.ask("Output dir [./z8_safe_dump]")
			if outDir == "" {
				outDir = "./z8_safe_dump"
			}
			if !u.ensureMaint() {
				continue
			}
			m, err := z8.DumpAccessibleRegions(u.sess, u.b, z8.DumpOptions{
				Scope:    z8.DumpScope(strings.ToLower(scopeStr)),
				OutDir:   outDir,
				Progress: os.Stdout,
			})
			if err != nil {
				u.say("Safe dump failed: %v", err)
				continue
			}
			u.say("=> Done: %d B dumped, %d B blackholes skipped -> %s",
				m.TotalBytesDumped, m.TotalBlackholeBytes, filepath.Join(outDir, "dump_manifest.json"))
		case "3":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			stateDir := u.ask("State dir [./z8_safety_state]")
			if stateDir == "" {
				stateDir = "./z8_safety_state"
			}
			canary := strings.ToLower(u.ask("Include reversible P5 4B NK01 canary write/restore? (Y/n)")) != "n"
			if canary && !u.a.ConfirmDangerous("Run Z8 P0..P5 prep + reversible 4B canary at inert 0x0a02984664") {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			// Temporarily close maint if open so P2 gate check runs cleanly.
			if u.maintOpen {
				_, _ = u.sess.Exec(u.b.AreaClose())
				u.maintOpen = false
			}
			rep, err := z8.RunP0ToP5(u.sess, u.b, stateDir, canary)
			if err != nil {
				u.say("P0..P5 FAILED: %v", err)
				continue
			}
			raw, _ := json.MarshalIndent(rep, "", "  ")
			u.say("%s", string(raw))
		case "4":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			if !u.ensureMaint() {
				continue
			}
			snap, err := z8.CaptureDGOSnapshot(u.sess, u.b)
			if err != nil {
				u.say("DGO snapshot failed: %v", err)
				continue
			}
			raw, _ := json.MarshalIndent(snap, "", "  ")
			u.say("%s", string(raw))
		case "5":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			stateDir := u.ask("Rollback state dir [./z8_dgo_state]")
			if stateDir == "" {
				stateDir = "./z8_dgo_state"
			}
			secHCG := strings.ToLower(u.ask("Arm Secondary HCG 0x02? (Y/n)")) != "n"
			lockPPC := strings.ToLower(u.ask("Lock PPC to 0x1000? (Y/n)")) != "n"
			if !u.a.ConfirmDangerous(fmt.Sprintf("Arm reversible Z8 DGO schedule (secHCG=%v lockPPC=%v)", secHCG, lockPPC)) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			if !u.ensureMaint() {
				continue
			}
			rbPath, rb, err := z8.ArmIsolatedSecondaryCG(u.sess, u.b, stateDir, secHCG, lockPPC)
			if err != nil {
				u.say("DGO arm failed: %v", err)
				continue
			}
			u.say("=> Armed %s (%d regions); rollback saved -> %s", rb.ProbeID, len(rb.Entries), rbPath)
		case "6":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			rbPath := u.ask("Rollback JSON path")
			if rbPath == "" {
				continue
			}
			if !u.a.ConfirmDangerous("Restore volatile DRAM from " + rbPath) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			if !u.ensureMaint() {
				continue
			}
			rec, err := z8.ApplyRollback(u.sess, u.b, rbPath)
			if err != nil {
				u.say("Rollback failed: %v", err)
				continue
			}
			u.say("=> Restored %d region(s) for %s", len(rec.Entries), rec.ProbeID)
		case "7":
			w, h := uint32(2760), uint32(1840)
			n := int(w * h)
			hcg, lcg, out := make([]uint16, n), make([]uint16, n), make([]uint16, n)
			for i := 0; i < n; i++ {
				hcg[i] = uint16(994 + (i*37)%15000)
				lcg[i] = uint16(1000 + (i*7)%14000)
			}
			cal, _ := z8.ProjectCal3to1(z8.DefaultIMX609Cal(z8.DGOModeCompand14B), 2, 2, w)
			for _, mode := range []uint8{z8.DGOModeCompand14B, z8.DGOModeLinear14B, z8.DGOModeLinear16BDbg} {
				cal.DGOMode = mode
				t0 := time.Now()
				rc := z8.DGOFuseFrame(&z8.DGOJob{HCGIn: hcg, LCGIn: lcg, RawOut: out, Cal: cal, Width: w, Height: h, StridePx: w})
				dt := time.Since(t0)
				u.say("  mode=%d (%dx%d): rc=%d in %.2f ms (%.1f MP/s)", mode, w, h, rc, float64(dt.Microseconds())/1000.0, (float64(n)/1e6)/dt.Seconds())
			}
		case "8":
			for _, p := range z8.HotExecFeasibilityMatrix() {
				u.say("[%v] %s\n   %s", p.LiveSafeNow, p.Plane, p.Summary)
			}
		case "9":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			if !u.ensureMaint() {
				continue
			}
			u.say("-- 0xF003 Versions (9 slots) --")
			for _, slot := range z8.AllVersionSlots {
				if r, err := u.sess.Exec(u.b.VersionRecord(slot.ID)); err == nil && r.OK {
					u.say("  slot %2d %-14s: %s", slot.ID, slot.Name, cmds.DecodeVersionRecord(r.Data))
				}
			}
			if r, err := u.sess.Exec(u.b.MemRead(0xf052, 0, 0, 0)); err == nil && r.OK {
				u.say("-- 0xF052 Smart Battery: %q (%dB)", z8.DecodeUTF16BestEffort(r.Data), len(r.Data))
			}
			if r, err := u.sess.Exec(u.b.Temperature()); err == nil && r.OK {
				u.say("-- 0xF271 Temps C: %.2f", cmds.DecodeTemperatureRecord(r.Data))
			}
			cEv := u.b.Raw(0x941c, []uint32{1}, nil)
			cEv.Danger = false
			if r, err := u.sess.Exec(cEv); err == nil && r.OK {
				if evs, err := z8.DecodeEventsEx(r.Data); err == nil {
					u.say("-- 0x941C EventsEx (peek): %d event(s)", len(evs))
				}
			}
		case "10":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			st := u.b.Raw(0x9201, nil, nil)
			st.Danger = false
			if r, err := u.sess.Exec(st); err != nil || !r.OK {
				u.say("0x9201 failed: %v %s", err, r.String())
				continue
			}
			time.Sleep(250 * time.Millisecond)
			gf := u.b.Raw(0x9428, nil, nil)
			gf.Danger = false
			if r, err := u.sess.Exec(gf); err == nil && r.OK {
				if hdr, jpg, err := z8.DecodeLiveViewExHeader(r.Data); err == nil {
					u.say("0x9428 v%d.%d: %dx%d jpg=%dB boxes=%d pdaf=%d thermal=%d",
						hdr.MajorVersion, hdr.MinorVersion, hdr.JPEGWidth, hdr.JPEGHeight,
						len(jpg), hdr.BoxCount, hdr.ActivePDAFPoints, hdr.ThermalWarning)
				}
			}
			sp := u.b.Raw(0x9202, nil, nil)
			sp.Danger = false
			_, _ = u.sess.Exec(sp)
		case "11":
			for _, e := range z8.CatalogSubcodes() {
				u.say("  0x%04X  0x%04X  %-12s  %s", e.Subcode, e.WireOp, e.Category, e.Summary)
			}
		case "12":
			if u.sess == nil {
				u.say("%s", i18n.T("tui.mem.open_first"))
				continue
			}
			if !u.ensureMaint() {
				continue
			}
			curWire := cmds.Z8DefaultWirelessCN
			if r, err := u.sess.Exec(u.b.Z8ReadRegion()); err == nil && r.OK && len(r.Data) >= 2 {
				curWire = r.Data[1]
				u.say("  Current RID 0x4C: dest=%s (0x%02x) wireless=0x%02x",
					cmds.Z8PublicDestinationShort(r.Data[0]), r.Data[0], curWire)
			}
			regStr := u.ask("Target Destination (JP or CN only)")
			dest, ok := cmds.ParseZ8PublicDestination(regStr)
			if !ok {
				u.say("Invalid destination (only JP [0x00] or CN [0x09] is permitted).")
				continue
			}
			wireHex := u.askHex("Wireless code (Enter to keep current)", uint32(curWire))
			u.exec(u.b.Z8WritePublicRegion(dest, uint8(wireHex)))
		case "13":
			u.pageZ8PatchBin()
		case "14":
			u.pageZ8Wave4Card()
		case "15":
			u.pageZ8LensDebug()
		}
	}
}

func defaultNKNModAssetPath(name string) string {
	cands := []string{
		filepath.Join("dist", "nknmod", name),
		filepath.Join("nknmod", name),
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		cands = append(cands, filepath.Join(dir, "nknmod", name))
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func writeFileAtomicTUI(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".nknopen_tui.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func loadStubManifestPair(stubPath, manifestPath string, resolveMissing bool) ([]byte, *z8.StubManifest, error) {
	var manifest *z8.StubManifest
	var stubBytes []byte
	mp := strings.TrimSpace(manifestPath)
	sp := strings.TrimSpace(stubPath)
	if mp != "" {
		m, err := z8.LoadStubManifest(mp)
		if err != nil {
			return nil, nil, err
		}
		manifest = m
	}
	if sp != "" {
		b, err := os.ReadFile(sp)
		if err != nil {
			return nil, nil, err
		}
		if manifest != nil {
			if err := z8.ValidateStubManifest(manifest, b); err != nil {
				return nil, nil, err
			}
		}
		stubBytes = b
	} else if manifest != nil && resolveMissing {
		_, b, err := z8.ResolveStubFromManifest(mp, manifest)
		if err != nil {
			return nil, nil, err
		}
		stubBytes = b
	}
	return stubBytes, manifest, nil
}

func (u *UI) pageZ8PatchBin() {
	defStub := defaultNKNModAssetPath("ml_stub.bin")
	defMan := defaultNKNModAssetPath("ml_stub.txt")
	for {
		u.say("\n--- Z8 v3.12 Official .bin ml_stub Patcher (Zero-Key / Zero-Nikon-Bytes) ---")
		u.say(" 1) Inspect Official Z_8_0312*.bin (5-module SHA-256 whitelist + guards + canary)")
		u.say(" 2) Patch Official .bin with ml_stub & Verify CRC/Diff")
		u.say(" 3) Verify Patched .bin (against optional stock baseline)")
		u.say(" 4) Revert Patched .bin back to 100%% Stock Z8 v3.12 [DANGEROUS]")
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask("PatchBin") {
		case "0", "":
			return
		case "1":
			inPath := u.ask("Official Z_8_0312.bin path")
			if inPath == "" {
				continue
			}
			stubPath := u.ask(fmt.Sprintf("Optional ml_stub.bin [%s]", defStub))
			if stubPath == "" {
				stubPath = defStub
			}
			manPath := u.ask(fmt.Sprintf("Optional ml_stub.txt [%s]", defMan))
			if manPath == "" {
				manPath = defMan
			}
			raw, err := os.ReadFile(inPath)
			if err != nil {
				u.say("Read failed: %v", err)
				continue
			}
			stubBytes, manifest, err := loadStubManifestPair(stubPath, manPath, false)
			if err != nil {
				u.say("Stub/manifest error: %v", err)
				continue
			}
			rep, err := z8.InspectZ8Bin(raw, z8.Z8InspectBinOptions{
				FirmwarePath: inPath,
				Stub:         stubBytes,
				Manifest:     manifest,
			})
			if err != nil {
				u.say("INSPECT REJECTED: %v", err)
				continue
			}
			z8.PrintZ8BinInspectReport(os.Stdout, rep)
		case "2":
			inPath := u.ask("Official Z_8_0312.bin path")
			if inPath == "" {
				continue
			}
			stubPath := u.ask(fmt.Sprintf("ml_stub.bin [%s]", defStub))
			if stubPath == "" {
				stubPath = defStub
			}
			manPath := u.ask(fmt.Sprintf("ml_stub.txt [%s]", defMan))
			if manPath == "" {
				manPath = defMan
			}
			outPath := u.ask("Output .bin path [Z_8_0313.bin]")
			if outPath == "" {
				outPath = "Z_8_0313.bin"
			}
			if filepath.Clean(inPath) == filepath.Clean(outPath) {
				u.say("Safety refusal: output path must not overwrite original official .bin")
				continue
			}
			ver := u.ask("Target version NN.NN (or 'keep') [03.13]")
			if ver == "" {
				ver = "03.13"
			}
			keepVer := strings.EqualFold(ver, "keep")
			if keepVer {
				ver = ""
			}
			tag := u.ask("Build tag [m0]")
			if tag == "" && !keepVer {
				tag = "m0"
			}
			upgrade := strings.ToLower(u.ask("Upgrade already-hooked .bin? (y/N)")) == "y"
			raw, err := os.ReadFile(inPath)
			if err != nil {
				u.say("Read failed: %v", err)
				continue
			}
			stubBytes, manifest, err := loadStubManifestPair(stubPath, manPath, true)
			if err != nil {
				u.say("Stub/manifest error: %v", err)
				continue
			}
			outRaw, rep, err := z8.PatchZ8Bin(raw, z8.Z8PatchBinOptions{
				Z8PatchOptions: fwunpack.Z8PatchOptions{
					Stub:         stubBytes,
					Version:      ver,
					Tag:          tag,
					KeepVersion:  keepVer,
					Upgrade:      upgrade,
					FirmwarePath: inPath,
				},
				Manifest:     manifest,
				ManifestPath: manPath,
			})
			if err != nil {
				u.say("PATCH FAILED: %v", err)
				continue
			}
			if err := writeFileAtomicTUI(outPath, outRaw); err != nil {
				u.say("Write output failed: %v", err)
				continue
			}
			u.say("=> PATCH + VERIFY PASS -> %s (%d B | %s -> %s | EG CRC16=%s | guards=%v canary=%v)",
				outPath, len(outRaw), rep.InputIdentity, rep.OutputIdentity, rep.EGCRC16Hex, rep.GuardsOK, rep.CanaryOK)
		case "3":
			verPath := u.ask("Patched .bin path to verify")
			if verPath == "" {
				continue
			}
			basePath := u.ask("Optional stock Z_8_0312.bin baseline (Enter to skip)")
			patchedRaw, err := os.ReadFile(verPath)
			if err != nil {
				u.say("Read failed: %v", err)
				continue
			}
			var baseRaw []byte
			if basePath != "" {
				baseRaw, err = os.ReadFile(basePath)
				if err != nil {
					u.say("Read baseline failed: %v", err)
					continue
				}
			}
			stubBytes, manifest, _ := loadStubManifestPair(defStub, defMan, false)
			vrep, err := z8.VerifyZ8Bin(patchedRaw, baseRaw, stubBytes, manifest, verPath, "", fwunpack.AuthOptions{})
			if err != nil {
				u.say("VERIFY FAILED: %v", err)
				continue
			}
			b, _ := json.MarshalIndent(vrep, "", "  ")
			u.say("%s", string(b))
		case "4":
			inPath := u.ask("Input .bin path")
			outPath := u.ask("Output stock-revert .bin path")
			if inPath == "" || outPath == "" || filepath.Clean(inPath) == filepath.Clean(outPath) {
				u.say("Specify distinct input and output .bin paths.")
				continue
			}
			if !u.a.ConfirmDangerous("Generate 100% stock Z8 v3.12 revert .bin -> " + outPath) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			ver := u.ask("Target version NN.NN (or 'keep') [03.14]")
			if ver == "" {
				ver = "03.14"
			}
			keepVer := strings.EqualFold(ver, "keep")
			if keepVer {
				ver = ""
			}
			raw, err := os.ReadFile(inPath)
			if err != nil {
				u.say("Read failed: %v", err)
				continue
			}
			outRaw, rep, err := z8.PatchZ8Bin(raw, z8.Z8PatchBinOptions{
				Z8PatchOptions: fwunpack.Z8PatchOptions{
					Version:      ver,
					Tag:          "s0",
					KeepVersion:  keepVer,
					Revert:       true,
					FirmwarePath: inPath,
				},
			})
			if err != nil {
				u.say("REVERT FAILED: %v", err)
				continue
			}
			if err := writeFileAtomicTUI(outPath, outRaw); err != nil {
				u.say("Write failed: %v", err)
				continue
			}
			u.say("=> STOCK REVERT PASS -> %s (%s -> %s)", outPath, rep.InputIdentity, rep.OutputIdentity)
		}
	}
}

func (u *UI) pageZ8Wave4Card() {
	for {
		u.say("\n--- Z8 Wave-4 Card Staging & Integrity Audit (Unified \\NKNMOD\\ + SUBJEYE.NKX + Slot-5 Lockout) ---")
		u.say(" 1) Stage Wave-4 Suite to Card (all files under ONE \\NKNMOD\\ folder; keeps card root clean)")
		u.say(" 2) Audit / Verify Staged Z8 Card (unified \\NKNMOD\\ or legacy root + CRC-32 + Slot-5 Lockout)")
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask("Wave4Card") {
		case "0", "":
			return
		case "1":
			cardDir := u.ask("Mounted card root (e.g. /Volumes/NKNREC or E:\\)")
			if cardDir == "" {
				continue
			}
			distDir := u.ask("Source dist/nknmod dir [dist/nknmod]")
			if distDir == "" {
				distDir = "dist/nknmod"
			}
			order := u.ask("Boot order (sd-first|cfe-first|sd-only|cfe-only) [sd-first]")
			if order == "" {
				order = "sd-first"
			}
			incStub := strings.ToLower(u.ask("Include ML_STUB.BIN + ML_STUB.TXT? (y/N)")) == "y"
			dryRun := strings.ToLower(u.ask("Dry-run only? (y/N)")) == "y"
			rep := z8.StageCard(cardDir, z8.CardStageOptions{
				DistDir:        distDir,
				BootOrder:      order,
				IncludeStub:    incStub,
				IncludeExt:     true,
				IncludePresets: true,
				IncludeModels:  true,
				DryRun:         dryRun,
				Progress:       os.Stdout,
			})
			z8.FormatCardStageReport(os.Stdout, rep)
		case "2":
			cardDir := u.ask("Card root or dist/nknmod dir to audit [dist/nknmod]")
			if cardDir == "" {
				cardDir = "dist/nknmod"
			}
			rep := z8.VerifyCard(cardDir)
			z8.FormatCardStageReport(os.Stdout, rep)
		}
	}
}

func (u *UI) openTUILensBackend(dumpDir string) (z8.LensMemBackend, func(), error) {
	if strings.TrimSpace(dumpDir) != "" {
		be, err := z8.OpenDumpLensBackend(dumpDir, false)
		if err != nil {
			return nil, nil, err
		}
		return be, func() { _ = be.Close() }, nil
	}
	if u.sess == nil {
		return nil, nil, fmt.Errorf("not connected via USB/PTP-IP and no offline --dump-dir specified")
	}
	cli := z8.NewProbeClientMaint(u.sess, u.b, true)
	be := z8.NewProbeLensBackend(cli, false)
	return be, func() { _ = be.Close() }, nil
}

func (u *UI) pageZ8LensDebug() {
	dumpDir := ""
	devUnlocked := false
	for {
		srcLabel := "live session"
		if dumpDir != "" {
			srcLabel = "dump:" + dumpDir
		}
		u.say("\n--- Z8 Lens & E->Z Adapter Developer Debug Suite (%s | dev_servo_unlock=%v) ---", srcLabel, devUnlocked)
		u.say(" 1) Set Offline Dump Directory (empty = live USB/PTP-IP)")
		u.say(" 2) Lens Info (mount dialect, ID/sub-ID, focal/Av/dist, FSM)")
		u.say(" 3) Full Telemetry Snapshot (+ optional JSON export)")
		u.say(" 4) 29x17 PDAF Triple-Map & Heatmap")
		u.say(" 5) Optical & EEPROM Telemetry (+ Bayer)")
		u.say(" 6) E->Z Adapter Bring-Up Diagnostics")
		u.say(" 7) Sub-CPU SPI3 Mount Log & Command Rings")
		u.say(" 8) Servo Read (Read-Only DRAM param_main diff vs SNOR stock)")
		u.say(" 9) Toggle Gate 6G-3 Developer AF-Servo Unlock [host dev tool ONLY]")
		u.say("10) AF-Servo Step (PTP 0x9204; dry-run or dev-unlocked) [BENCH]")
		u.say("11) AF-Servo Sweep (PTP 0x9204; dry-run or dev-unlocked) [BENCH]")
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask("LensDbg") {
		case "0", "":
			return
		case "1":
			dumpDir = strings.TrimSpace(u.ask("Offline Z8 dump dir (Enter for live USB)"))
		case "2":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Lens info error: %v", err)
				continue
			}
			rep, err := z8.CaptureLensInfo(be)
			done()
			if err != nil {
				u.say("Lens info failed: %v", err)
				continue
			}
			fmt.Print(z8.FormatLensInfo(rep))
		case "3":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Lens telemetry error: %v", err)
				continue
			}
			snap, err := z8.CaptureLensSnapshot(be)
			done()
			if err != nil {
				u.say("Lens telemetry failed: %v", err)
				continue
			}
			fmt.Print(z8.FormatLensSnapshot(snap, false))
			if outPath := strings.TrimSpace(u.ask("Export JSON path (Enter to skip)")); outPath != "" {
				raw, _ := json.MarshalIndent(snap, "", "  ")
				if err := writeFileAtomicTUI(outPath, append(raw, '\n')); err != nil {
					u.say("Export failed: %v", err)
				} else {
					u.say("=> Exported JSON -> %s", outPath)
				}
			}
		case "4":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("PDAF error: %v", err)
				continue
			}
			rep, err := z8.CapturePDAFReport(be)
			done()
			if err != nil {
				u.say("PDAF failed: %v", err)
				continue
			}
			fmt.Print(z8.FormatPDAFReport(rep, true))
		case "5":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Optical error: %v", err)
				continue
			}
			rep, err := z8.CaptureOpticalTelemetry(be, true)
			done()
			if err != nil {
				u.say("Optical failed: %v", err)
				continue
			}
			fmt.Print(z8.FormatOpticalTelemetry(rep))
		case "6":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Adapter error: %v", err)
				continue
			}
			rep, err := z8.CaptureAdapterDiagnostics(be, true)
			done()
			if err != nil {
				u.say("Adapter failed: %v", err)
				continue
			}
			fmt.Print(z8.FormatAdapterDiagnostics(rep))
		case "7":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Mount log error: %v", err)
				continue
			}
			rep, err := z8.CaptureMountLog(be, 64, 64, false)
			done()
			if err != nil {
				u.say("Mount log failed: %v", err)
				continue
			}
			fmt.Print(z8.FormatMountLog(rep))
		case "8":
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Servo read error: %v", err)
				continue
			}
			stock, err := z8.ReadStockParamMain(be, "")
			if err != nil {
				done()
				u.say("Read stock param_main failed: %v", err)
				continue
			}
			_, pmVA, err := z8.VerifyParamMainTarget(be)
			if err != nil {
				done()
				u.say("Verify param_main target failed: %v", err)
				continue
			}
			live, err := be.Read(pmVA, uint32(z8.ParamMainSize))
			done()
			if err != nil {
				u.say("Read live param_main failed: %v", err)
				continue
			}
			diff, err := z8.DiffParamMain(live, stock)
			if err != nil {
				u.say("Diff failed: %v", err)
				continue
			}
			diff.ParamMainVA = fmt.Sprintf("0x%010X", pmVA)
			fmt.Print(z8.FormatParamMainDiff(diff, false))
		case "9":
			if !devUnlocked {
				u.say("Gate 6G-3: AF-Servo bench controls exist strictly in host dev tools (NEVER in camera NKNMOD.BIN).")
				if u.a.ConfirmDangerous("Unlock host developer AF-Servo bench controls (zero SNOR/flash writes)") {
					devUnlocked = true
				}
			} else {
				devUnlocked = false
				u.say("Developer AF-Servo bench controls locked.")
			}
		case "10":
			dirStr := u.ask("Direction (near|far) [near]")
			if dirStr == "" {
				dirStr = "near"
			}
			dir, _, err := z8.ParseFocusDir(dirStr)
			if err != nil {
				u.say("Invalid dir: %v", err)
				continue
			}
			step, _ := strconv.Atoi(u.ask("Step count (1..2000) [50]"))
			if step <= 0 {
				step = 50
			}
			dryRun := strings.ToLower(u.ask("Dry-run only? (Y/n)")) != "n"
			if !dryRun && !devUnlocked {
				u.say("REFUSED (Gate 6G-3): unlock option 9 first before live motor actuation.")
				continue
			}
			if !dryRun && !u.a.ConfirmDangerous(fmt.Sprintf("Actuate focus motor dir=%s step=%d via PTP 0x9204", dirStr, step)) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Servo step error: %v", err)
				continue
			}
			var drv z8.FocusMotorDriver
			if u.sess != nil && dumpDir == "" {
				drv = &z8.PTPFocusDriver{Sess: u.sess, B: u.b}
			}
			rep, err := z8.RunServoStep(be, drv, z8.ServoStepOptions{
				Dir:              dir,
				Step:             uint32(step),
				DryRun:           dryRun,
				IKnowWhatImDoing: devUnlocked,
			})
			done()
			if err != nil {
				u.say("Servo step failed: %v", err)
				continue
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			u.say("%s", string(b))
		case "11":
			dirStr := u.ask("Direction (near|far) [near]")
			if dirStr == "" {
				dirStr = "near"
			}
			dir, _, err := z8.ParseFocusDir(dirStr)
			if err != nil {
				u.say("Invalid dir: %v", err)
				continue
			}
			step, _ := strconv.Atoi(u.ask("Step increment (1..2000) [50]"))
			if step <= 0 {
				step = 50
			}
			cnt, _ := strconv.Atoi(u.ask("Steps count (1..50) [5]"))
			if cnt <= 0 {
				cnt = 5
			}
			bidir := strings.ToLower(u.ask("Bidirectional out-and-back? (Y/n)")) != "n"
			dryRun := strings.ToLower(u.ask("Dry-run only? (Y/n)")) != "n"
			if !dryRun && !devUnlocked {
				u.say("REFUSED (Gate 6G-3): unlock option 9 first before live motor actuation.")
				continue
			}
			if !dryRun && !u.a.ConfirmDangerous(fmt.Sprintf("Actuate focus sweep dir=%s step=%dx%d bidir=%v", dirStr, step, cnt, bidir)) {
				u.say("%s", i18n.T("app.cancelled"))
				continue
			}
			be, done, err := u.openTUILensBackend(dumpDir)
			if err != nil {
				u.say("Servo sweep error: %v", err)
				continue
			}
			var drv z8.FocusMotorDriver
			if u.sess != nil && dumpDir == "" {
				drv = &z8.PTPFocusDriver{Sess: u.sess, B: u.b}
			}
			rep, err := z8.RunServoSweep(be, drv, z8.ServoSweepOptions{
				Dir:              dir,
				StepSize:         uint32(step),
				StepsCount:       cnt,
				Bidirectional:    bidir,
				DryRun:           dryRun,
				IKnowWhatImDoing: devUnlocked,
			})
			done()
			if err != nil {
				u.say("Servo sweep failed: %v", err)
				continue
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			u.say("%s", string(b))
		}
	}
}
