// SPDX-License-Identifier: Apache-2.0
// Package z8 implements Nikon Z8 (v3.12 / EXPEED 7 SC2007 + IMX609) service-mode
// diagnostics, guarded accessible-region dumping, P0..P5 volatile-DRAM safety
// checkpoints, DGO sensor telemetry/reversible probing, bit-exact DGO fusion,
// and discovered PTP/service command decoders.
//
// Zero camera firmware bytes are included. All addresses and layouts are
// interface constants verified against Z8 v3.12 protocol/memory maps.
package z8

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/opcode"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// AnchorSpec describes one cross-version (03.10/03.11/03.12, delta=0) .data
// golden fingerprint checked before any volatile 0xF033 RAM write.
type AnchorSpec struct {
	Name                string   `json:"name"`
	VA                  uint64   `json:"va"`
	ExpectedVariantsHex []string `json:"expected_variants_hex"`
}

// GoldenAnchors are the 6 immutable .data fingerprints verified identical across
// Z8 firmware 03.10, 03.11, and 03.12.
var GoldenAnchors = []AnchorSpec{
	{
		Name:                "ptp_l3_table1",
		VA:                  0x0a02984160,
		ExpectedVariantsHex: []string{"011000000100000001000000000000000000000000000000fc00000000000000"},
	},
	{
		Name:                "ptp_l3_t1_sentinel",
		VA:                  0x0a02984660,
		ExpectedVariantsHex: []string{"000000000000000000000000000000000000000000000000c400000000000000"},
	},
	{
		Name:                "rom_b_spectral",
		VA:                  0x0a029d9b96,
		ExpectedVariantsHex: []string{"a700ac00b600c000cb00d400da00df00"},
	},
	{
		Name:                "imx609_reg_dump",
		VA:                  0x0a02a98398,
		ExpectedVariantsHex: []string{"0100000002000000120000001300000018000000190000001a0000001b000000"},
	},
	{
		Name:                "imx609_iso_pgc",
		VA:                  0x0a02aa9226,
		ExpectedVariantsHex: []string{"000000360400000000000000000000004c03004d050000000000000000000000"},
	},
	{
		Name: "c30_cap_table",
		VA:   0x0a029ca9cc,
		ExpectedVariantsHex: []string{
			"090000000f0000001e00000024000000", // stock: 9, 15, 30, 36
			"090000000f0000001000000010000000", // clamped: 9, 15, 16, 16
		},
	},
}

// Inert P5 canary location: pad_04 inside Table 1 zero-opcode sentinel.
const (
	CanaryVA     uint64 = 0x0a02984664
	Rule1ProbeVA uint64 = 0x0a02ab2000
	C30CapVA     uint64 = 0x0a029ca9cc
	GLimitVA     uint64 = 0x0a03bc6bac
)

var (
	CanaryExpectedOrig = []byte{0x00, 0x00, 0x00, 0x00}
	CanaryPayload      = []byte{0x4E, 0x4B, 0x30, 0x31} // "NK01"
)

// Hard live-system volatile-write exclusion windows beyond 0x40800918 Rules 1..5.
type writeRedline struct {
	start  uint64
	end    uint64
	reason string
}

var liveWriteRedlines = []writeRedline{
	{0x0a04b8c000, 0x0a04c50000, "EL1 TTBR0/TTBR1 & L2/L3 page table pool (live SMP page-table mutation forbidden)"},
	{0x0a0f7ff000, 0x0a0f7fffff, "HALT / power-off handoff mailbox (0x0a0f7ff100)"},
	{0x0a03bc7000, 0x0a03bc7fff, "AF lens-motor actuator command page"},
	{0x000c851000, 0x000c851fff, "active IPCU DSP frame mailbox"},
}

// CheckLiveSafeAccess enforces all Z8 EL1 MMU, 0x40800918, MMIO len=4..7, and
// live-system redline guards before issuing 0xF032/0xF033 on real hardware.
func CheckLiveSafeAccess(addr, length uint64, write, allowMMIO bool) error {
	if err := opcode.ValidateZ8AddrSpan(addr, length, write, allowMMIO); err != nil {
		return err
	}
	end := addr + length - 1
	// Guard Device-nGnRnE MMIO against memcpy 0x4127a980 overlapping len=4..7 double access
	// and require 8-byte alignment for len >= 8.
	if reg, ok := opcode.LookupZ8Region(addr, 1); ok && reg.IsMMIO {
		if length >= 4 && length <= 7 {
			return fmt.Errorf("MMIO len=%d forbidden (memcpy 0x4127a980 executes two overlapping 32-bit accesses for len=4..7)", length)
		}
		if length >= 8 && (addr%8 != 0 || length%8 != 0) {
			return fmt.Errorf("MMIO len>=8 requires 8-byte alignment (addr=0x%010x len=%d)", addr, length)
		}
	}
	if write {
		for _, rl := range liveWriteRedlines {
			if addr <= rl.end && end >= rl.start {
				return fmt.Errorf("blocked by live write redline [0x%010x..0x%010x]: %s", rl.start, rl.end, rl.reason)
			}
		}
	}
	return nil
}

// RollbackEntry records one pre-write DRAM slice for exact restoration.
type RollbackEntry struct {
	Label       string `json:"label"`
	AddressHex  string `json:"address_hex"`
	OriginalHex string `json:"original_hex"`
	PatchedHex  string `json:"patched_hex"`
}

// RollbackRecord persists single- or multi-region pre-write snapshots.
type RollbackRecord struct {
	ProbeID   string          `json:"probe_id"`
	CreatedAt string          `json:"created_at"`
	Entries   []RollbackEntry `json:"entries"`
}

// SaveRollbackNoOverwrite writes a rollback JSON file using O_EXCL so an
// existing pre-patch backup can never be silently overwritten.
func SaveRollbackNoOverwrite(path string, rec RollbackRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("refusing to overwrite rollback record %s: %w", path, err)
	}
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		return err
	}
	return f.Sync()
}

// LoadRollback reads and decodes a saved RollbackRecord JSON file.
func LoadRollback(path string) (RollbackRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return RollbackRecord{}, err
	}
	var rec RollbackRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return RollbackRecord{}, err
	}
	if len(rec.Entries) == 0 {
		return RollbackRecord{}, fmt.Errorf("rollback file %s has zero entries", path)
	}
	return rec, nil
}

// FingerprintReport is persisted after P3 succeeds.
type FingerprintReport struct {
	Model             string            `json:"model"`
	Firmware          string            `json:"firmware"`
	Rule1DenylistOK   bool              `json:"rule1_denylist_ok"`
	AllAnchorsMatched bool              `json:"all_anchors_matched"`
	CheckedAt         string            `json:"checked_at"`
	Anchors           map[string]string `json:"anchors"`
}

// DualLayerOK verifies BOTH outer ResponseCode == 0x2001 and inner r1 == 0x2001.
func DualLayerOK(res transport.Result) bool {
	if !res.OK || res.Code != ptp.RCOK {
		return false
	}
	if len(res.Params) > 0 && res.Params[0] != uint32(ptp.RCOK) {
		return false
	}
	return true
}

// InnerR1 extracts inner r1 from a 0x94FD/FE/FF response (0 if absent).
func InnerR1(res transport.Result) uint16 {
	if len(res.Params) == 0 {
		return 0
	}
	return uint16(res.Params[0])
}

// ReadRAM reads arbitrary length from a guarded Z8 64-bit VA using 0xF032 in <=1024B chunks.
// Requires 0xF001 maintenance mode already active.
func ReadRAM(sess transport.Session, b *cmds.Builder, addr, length uint64, allowMMIO bool) ([]byte, error) {
	if err := CheckLiveSafeAccess(addr, length, false, allowMMIO); err != nil {
		return nil, err
	}
	out := make([]byte, 0, length)
	opts := cmds.AddrOptions{AllowMMIO: allowMMIO}
	for off := uint64(0); off < length; {
		rem := length - off
		chunk := uint32(opcode.MaxAddrTransfer)
		if rem < uint64(chunk) {
			chunk = uint32(rem)
		}
		c := b.AddrReadOpts(addr+off, chunk, opts)
		if why := c.Blocked(); why != "" {
			return nil, fmt.Errorf("blocked: %s", why)
		}
		res, err := sess.Exec(c)
		if err != nil {
			return nil, fmt.Errorf("0xf032 @ 0x%010x: %w", addr+off, err)
		}
		if !DualLayerOK(res) {
			return nil, fmt.Errorf("0xf032 @ 0x%010x rejected: %s (r1=0x%04x)", addr+off, res.String(), InnerR1(res))
		}
		if uint32(len(res.Data)) != chunk {
			return nil, fmt.Errorf("0xf032 @ 0x%010x short read: want %dB got %dB", addr+off, chunk, len(res.Data))
		}
		out = append(out, res.Data...)
		off += uint64(chunk)
	}
	return out, nil
}

// WriteRAM writes arbitrary length to a guarded Z8 64-bit VA using 0xF033 in <=1024B chunks.
// Requires 0xF001 maintenance mode already active.
func WriteRAM(sess transport.Session, b *cmds.Builder, addr uint64, data []byte, allowMMIO bool) error {
	if len(data) == 0 {
		return fmt.Errorf("empty write payload")
	}
	if err := CheckLiveSafeAccess(addr, uint64(len(data)), true, allowMMIO); err != nil {
		return err
	}
	opts := cmds.AddrOptions{AllowMMIO: allowMMIO}
	total := uint64(len(data))
	for off := uint64(0); off < total; {
		rem := total - off
		chunk := uint32(opcode.MaxAddrTransfer)
		if rem < uint64(chunk) {
			chunk = uint32(rem)
		}
		c := b.AddrWriteOpts(addr+off, data[off:off+uint64(chunk)], opts)
		if why := c.Blocked(); why != "" {
			return fmt.Errorf("blocked: %s", why)
		}
		res, err := sess.Exec(c)
		if err != nil {
			return fmt.Errorf("0xf033 @ 0x%010x: %w", addr+off, err)
		}
		if !DualLayerOK(res) {
			return fmt.Errorf("0xf033 @ 0x%010x rejected: %s (r1=0x%04x)", addr+off, res.String(), InnerR1(res))
		}
		off += uint64(chunk)
	}
	return nil
}

// VerifyRule1PositiveControl issues a read-only 16B 0xF032 probe against Rule 1
// (0x0a02ab2000) and asserts the camera rejects it with r1=0x201D and 0 data bytes.
func VerifyRule1PositiveControl(sess transport.Session, b *cmds.Builder) error {
	c := b.AddrReadOpts(Rule1ProbeVA, 16, cmds.AddrOptions{Force: true})
	res, err := sess.Exec(c)
	if err != nil {
		return fmt.Errorf("rule1 positive control transport error: %w", err)
	}
	r1 := InnerR1(res)
	// Note: transport.Exec maps inner r1 != 0x2001 into res.Code == r1 & res.OK == false.
	if (res.Code != ptp.RCInvalidDevicePropValue && r1 != uint16(ptp.RCInvalidDevicePropValue)) || len(res.Data) != 0 {
		return fmt.Errorf("rule1 positive control @ 0x%010x unexpected response: %s (r1=0x%04x data=%dB)",
			Rule1ProbeVA, res.String(), r1, len(res.Data))
	}
	return nil
}

// VerifyAllAnchors reads and validates all 6 cross-version Z8 .data golden anchors.
func VerifyAllAnchors(sess transport.Session, b *cmds.Builder) (map[string]string, error) {
	matched := make(map[string]string, len(GoldenAnchors))
	for _, a := range GoldenAnchors {
		byteLen := uint64(len(a.ExpectedVariantsHex[0]) / 2)
		raw, err := ReadRAM(sess, b, a.VA, byteLen, false)
		if err != nil {
			return nil, fmt.Errorf("anchor %s @ 0x%010x read failed: %w", a.Name, a.VA, err)
		}
		got := hex.EncodeToString(raw)
		ok := false
		for _, want := range a.ExpectedVariantsHex {
			if strings.EqualFold(got, want) {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("anchor %s @ 0x%010x mismatch: got=%s", a.Name, a.VA, got)
		}
		matched[a.Name] = got
	}
	return matched, nil
}

// P0ToP5Report summarizes the graded live safety prep & reversible canary test.
type P0ToP5Report struct {
	P0GuardChecks   int               `json:"p0_guard_checks"`
	P1Model         string            `json:"p1_model"`
	P1Firmware      string            `json:"p1_firmware"`
	P1Serial        string            `json:"p1_serial"`
	P1BatteryPct    int               `json:"p1_battery_pct"`
	P2MaintGateOK   bool              `json:"p2_maint_gate_ok"`
	P2IdempotentOK  bool              `json:"p2_idempotent_201e_ok"`
	P2ICUVersion    string            `json:"p2_icu_version"`
	P2ShutterTotal  uint32            `json:"p2_shutter_total"`
	P2TempsC        []float64         `json:"p2_temps_c"`
	P3Rule1DenyOK   bool              `json:"p3_rule1_deny_ok"`
	P3Anchors       map[string]string `json:"p3_anchors"`
	P3Fingerprint   string            `json:"p3_fingerprint_file,omitempty"`
	P4DGOSnapshot   *DGOSnapshot      `json:"p4_dgo_snapshot,omitempty"`
	P5CanaryTested  bool              `json:"p5_canary_tested"`
	P5CanaryReadHex string            `json:"p5_canary_readback_hex,omitempty"`
	P5RestoredHex   string            `json:"p5_restored_hex,omitempty"`
	P5RollbackFile  string            `json:"p5_rollback_file,omitempty"`
}

// RunP0OfflineChecks validates all local address/guard/anchor invariants without touching hardware.
func RunP0OfflineChecks() (int, error) {
	checks := 0
	expectOK := func(name string, err error) error {
		checks++
		if err != nil {
			return fmt.Errorf("P0 %s expected OK, got: %w", name, err)
		}
		return nil
	}
	expectErr := func(name string, err error) error {
		checks++
		if err == nil {
			return fmt.Errorf("P0 %s expected block, got OK", name)
		}
		return nil
	}
	if len(GoldenAnchors) != 6 {
		return checks, fmt.Errorf("P0 expected 6 golden anchors, got %d", len(GoldenAnchors))
	}
	checks++
	if err := expectOK("canary_write", CheckLiveSafeAccess(CanaryVA, 4, true, false)); err != nil {
		return checks, err
	}
	if err := expectOK("pgc_table_write", CheckLiveSafeAccess(IMX609PGCVA, 224, true, false)); err != nil {
		return checks, err
	}
	if err := expectOK("ocrom_read", CheckLiveSafeAccess(0x0008000000, 1024, false, false)); err != nil {
		return checks, err
	}
	if err := expectOK("mmio_2b_read", CheckLiveSafeAccess(0x0015083000, 2, false, true)); err != nil {
		return checks, err
	}
	if err := expectErr("snor_write", CheckLiveSafeAccess(0x0040160000, 16, true, true)); err != nil {
		return checks, err
	}
	if err := expectErr("ocrom_write", CheckLiveSafeAccess(0x0008000000, 16, true, true)); err != nil {
		return checks, err
	}
	if err := expectErr("unmapped_hole", CheckLiveSafeAccess(0x0048000000, 16, false, true)); err != nil {
		return checks, err
	}
	if err := expectErr("mmio_len4_double_access", CheckLiveSafeAccess(0x0015083000, 4, false, true)); err != nil {
		return checks, err
	}
	if err := expectErr("ttbr0_write", CheckLiveSafeAccess(0x0a04b8c000, 8, true, false)); err != nil {
		return checks, err
	}
	if err := expectErr("halt_write", CheckLiveSafeAccess(0x0a0f7ff100, 4, true, false)); err != nil {
		return checks, err
	}
	if err := expectErr("af_motor_write", CheckLiveSafeAccess(0x0a03bc7000, 4, true, false)); err != nil {
		return checks, err
	}
	return checks, nil
}

// RunP0ToP5 executes the full graded Z8 v3.12 safety preparation suite:
//   - P0: Offline guard & anchor invariants
//   - P1: Device summary (model/fw/serial/battery)
//   - P2: 0xA004 pre-gate -> 0xF001 open -> 0x201E idempotency -> version/temp/shutter -> 0xF002 close check
//   - P3: Rule 1 positive control (r1=0x201D) + all 6 .data golden anchors + fingerprint file
//   - P4: Read-only live DGO sensor telemetry snapshot (CTX/SH/APP_LIVE/APP_SAVED/TgDebug/PGC/SLOTS)
//   - P5 (when runCanary==true): Reversible 4B 0xF033 canary ("NK01") at inert 0x0a02984664 + immediate restore to 00000000
func RunP0ToP5(sess transport.Session, b *cmds.Builder, stateDir string, runCanary bool) (*P0ToP5Report, error) {
	rep := &P0ToP5Report{}
	n, err := RunP0OfflineChecks()
	rep.P0GuardChecks = n
	if err != nil {
		return rep, err
	}

	// P1: Device summary
	if sr, ok := sess.(transport.DeviceSummaryReader); ok {
		if sum, err := sr.ReadDeviceSummary(); err == nil {
			rep.P1Model = sum.Model
			rep.P1Firmware = sum.FirmwareVersion
			rep.P1Serial = sum.SerialNumber
			rep.P1BatteryPct = sum.BatteryLevel
		}
	}

	// P2: Pre-maintenance gate check (if maint already closed, 0xF003 must return 0xA004)
	preRes, err := sess.Exec(b.Version("ICU"))
	if err != nil {
		return rep, fmt.Errorf("P2 pre-gate transport error: %w", err)
	}
	if preRes.Code == ptp.RCNikonInvalidStatus || InnerR1(preRes) == uint16(ptp.RCNikonInvalidStatus) {
		rep.P2MaintGateOK = true
	}

	// Enter maintenance mode
	openRes, err := sess.Exec(b.AreaOpen())
	if err != nil {
		return rep, fmt.Errorf("P2 0xf001 open failed: %w", err)
	}
	r1Open := InnerR1(openRes)
	if !openRes.OK && r1Open != uint16(ptp.RCSessionAlreadyOpen) {
		return rep, fmt.Errorf("P2 0xf001 rejected: %s", openRes.String())
	}
	defer func() {
		_, _ = sess.Exec(b.AreaClose())
	}()

	// Re-enter 0xF001 to verify idempotent r1=0x201E
	reRes, err := sess.Exec(b.AreaOpen())
	if err == nil && (reRes.Code == ptp.RCSessionAlreadyOpen || InnerR1(reRes) == uint16(ptp.RCSessionAlreadyOpen)) {
		rep.P2IdempotentOK = true
	}

	// Read ICU version (slot 4), shutter total, temperature
	if vr, err := sess.Exec(b.Version("ICU")); err == nil && vr.OK {
		rep.P2ICUVersion = cmds.DecodeVersionRecord(vr.Data)
	}
	if sr, err := sess.Exec(b.ShutterTotal()); err == nil && sr.OK {
		if cnt, ok := cmds.DecodeShutterTotal(sr.Data); ok {
			rep.P2ShutterTotal = cnt
		}
	}
	if tr, err := sess.Exec(b.Temperature()); err == nil && tr.OK {
		rep.P2TempsC = cmds.DecodeTemperatureRecord(tr.Data)
	}

	// Verify firmware string matches Z8 3.12 family before any 64-bit probes/writes
	if rep.P2ICUVersion != "" && !strings.HasPrefix(rep.P2ICUVersion, "0312") && !strings.HasPrefix(rep.P2ICUVersion, "0311") && !strings.HasPrefix(rep.P2ICUVersion, "0310") {
		return rep, fmt.Errorf("P2 refused: unexpected ICU firmware %q (expected 0310/0311/0312)", rep.P2ICUVersion)
	}

	// P3: Rule 1 denylist positive control + 6 golden anchors
	if err := VerifyRule1PositiveControl(sess, b); err != nil {
		return rep, err
	}
	rep.P3Rule1DenyOK = true

	anchors, err := VerifyAllAnchors(sess, b)
	if err != nil {
		return rep, err
	}
	rep.P3Anchors = anchors

	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o755); err != nil {
			return rep, err
		}
		fpPath := filepath.Join(stateDir, "z8_live_fingerprint.json")
		fp := FingerprintReport{
			Model:             rep.P1Model,
			Firmware:          rep.P2ICUVersion,
			Rule1DenylistOK:   true,
			AllAnchorsMatched: true,
			CheckedAt:         time.Now().UTC().Format(time.RFC3339),
			Anchors:           anchors,
		}
		if raw, err := json.MarshalIndent(fp, "", "  "); err == nil {
			_ = os.WriteFile(fpPath, append(raw, '\n'), 0o644)
			rep.P3Fingerprint = fpPath
		}
	}

	// P4: Live read-only DGO telemetry snapshot
	snap, err := CaptureDGOSnapshot(sess, b)
	if err != nil {
		return rep, fmt.Errorf("P4 DGO snapshot failed: %w", err)
	}
	rep.P4DGOSnapshot = snap

	// P5: Reversible 4-byte 0xF033 canary at inert 0x0a02984664
	if runCanary {
		orig, err := ReadRAM(sess, b, CanaryVA, 4, false)
		if err != nil {
			return rep, fmt.Errorf("P5 canary pre-read failed: %w", err)
		}
		if !bytes.Equal(orig, CanaryExpectedOrig) {
			return rep, fmt.Errorf("P5 canary pad_04 @ 0x%010x is not all-zero (%x); aborting write", CanaryVA, orig)
		}

		if stateDir != "" {
			rbName := fmt.Sprintf("p5_canary_rollback_%s.json", time.Now().UTC().Format("20060102T150405Z"))
			rbPath := filepath.Join(stateDir, rbName)
			rb := RollbackRecord{
				ProbeID:   "p5-hotwrite-canary",
				CreatedAt: time.Now().UTC().Format(time.RFC3339),
				Entries: []RollbackEntry{{
					Label:       "ptp_l3_t1_sentinel_pad04",
					AddressHex:  fmt.Sprintf("0x%010x", CanaryVA),
					OriginalHex: hex.EncodeToString(orig),
					PatchedHex:  hex.EncodeToString(CanaryPayload),
				}},
			}
			if err := SaveRollbackNoOverwrite(rbPath, rb); err != nil {
				return rep, err
			}
			rep.P5RollbackFile = rbPath
		}

		// Write NK01, read back, and ALWAYS restore original bytes immediately.
		writeErr := WriteRAM(sess, b, CanaryVA, CanaryPayload, false)
		var readback []byte
		if writeErr == nil {
			readback, writeErr = ReadRAM(sess, b, CanaryVA, 4, false)
			rep.P5CanaryReadHex = hex.EncodeToString(readback)
		}
		restoreErr := WriteRAM(sess, b, CanaryVA, orig, false)
		var afterRestore []byte
		if restoreErr == nil {
			afterRestore, restoreErr = ReadRAM(sess, b, CanaryVA, 4, false)
			rep.P5RestoredHex = hex.EncodeToString(afterRestore)
		}
		if restoreErr != nil || !bytes.Equal(afterRestore, orig) {
			return rep, fmt.Errorf("P5 CRITICAL restore mismatch (got=%x, err=%v); rollback file=%s", afterRestore, restoreErr, rep.P5RollbackFile)
		}
		if writeErr != nil {
			return rep, fmt.Errorf("P5 write/readback failed (original value restored cleanly): %w", writeErr)
		}
		if !bytes.Equal(readback, CanaryPayload) {
			return rep, fmt.Errorf("P5 readback mismatch (original value restored): want %x got %x", CanaryPayload, readback)
		}
		rep.P5CanaryTested = true
	}

	return rep, nil
}

// ApplyRollback restores every region listed in a RollbackRecord after verifying all 6 golden anchors.
func ApplyRollback(sess transport.Session, b *cmds.Builder, path string) (*RollbackRecord, error) {
	rec, err := LoadRollback(path)
	if err != nil {
		return nil, err
	}
	if _, err := VerifyAllAnchors(sess, b); err != nil {
		return nil, fmt.Errorf("rollback anchor verification failed: %w", err)
	}
	for _, e := range rec.Entries {
		addr, err := parseHexUint64(e.AddressHex)
		if err != nil {
			return nil, fmt.Errorf("bad address %q in %s: %w", e.AddressHex, e.Label, err)
		}
		orig, err := hex.DecodeString(strings.ReplaceAll(e.OriginalHex, " ", ""))
		if err != nil || len(orig) == 0 {
			return nil, fmt.Errorf("bad original_hex in %s: %w", e.Label, err)
		}
		if err := WriteRAM(sess, b, addr, orig, false); err != nil {
			return nil, fmt.Errorf("restore %s @ 0x%010x write failed: %w", e.Label, addr, err)
		}
		verify, err := ReadRAM(sess, b, addr, uint64(len(orig)), false)
		if err != nil || !bytes.Equal(verify, orig) {
			return nil, fmt.Errorf("restore %s @ 0x%010x verify mismatch (err=%v)", e.Label, addr, err)
		}
	}
	return &rec, nil
}

func parseHexUint64(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	var v uint64
	_, err := fmt.Sscanf(s, "%x", &v)
	return v, err
}
