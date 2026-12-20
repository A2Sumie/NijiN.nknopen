// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
)

func TestMailboxNKDLAndNKNCFieldsRoundTrip(t *testing.T) {
	in := ProbeMailboxHeader{
		Magic:        NKNProbeMboxMagic,
		ABIVersion:   NKNProbeABIVersion,
		MboxSize:     NKNProbeMboxSize,
		DiagRingSize: NKDLTotalSize,
		DiagRingVA:   NKDLVA,
		CfgFlags:     NKNCFlagLoaded | NKNCFlagAutoProbe | NKNCFlagResumed,
		NKDLBootGen:  7,
	}
	raw := EncodeProbeMailboxHeader(in)
	out, err := DecodeProbeMailboxHeader(raw)
	if err != nil {
		t.Fatalf("DecodeProbeMailboxHeader: %v", err)
	}
	if out.DiagRingSize != NKDLTotalSize || out.DiagRingVA != NKDLVA ||
		out.CfgFlags != (NKNCFlagLoaded|NKNCFlagAutoProbe|NKNCFlagResumed) || out.NKDLBootGen != 7 {
		t.Fatalf("mailbox NKDL/NKNC header round-trip mismatch: %+v", out)
	}
}

func TestNKDLDecodeRLEWraparoundZigZagAndLiveRead(t *testing.T) {
	// Build a compressed NKDL stream covering BOOT, GRCH1_REARM + repeat, MF (negative zigzag defocus),
	// LENS, and an unflushed rep_pending repeat in the header, wrapped around the end of NKDLDataSize!
	var stream []byte
	emitEvt := func(id uint8, dt, a0, a1 uint64) {
		stream = append(stream, id)
		stream = AppendULEB128(stream, dt)
		stream = AppendULEB128(stream, a0)
		stream = AppendULEB128(stream, a1)
	}
	emitRep := func(dt, cnt uint64) {
		stream = append(stream, NKDLRecRepeat)
		stream = AppendULEB128(stream, dt)
		stream = AppendULEB128(stream, cnt)
	}

	// Zigzag(-125) = (-125 << 1) ^ -1 = 249
	zzNeg125 := uint64((int64(-125) << 1) ^ (int64(-125) >> 63))
	emitEvt(NKDLEvtBoot, 999, 3, 0xb63c4790)                     // first record: ignores dt=999 -> time=1000ms
	emitEvt(NKDLEvtGRCH1Rearm, 250, uint64(NKDLG1Pal|NKDLG1ZOrder), 1) // 1250ms
	emitRep(500, 4)                                               // 4 repeats -> count=5, last=1750ms
	emitEvt(NKDLEvtMF, 100, 0x1d, zzNeg125)                       // 1850ms, defocus=-125um
	emitEvt(NKDLEvtLens, 50, 1500, 1324)                          // 1900ms, f_nom=150.0mm f_act=132.4mm

	// Place stream across wrap boundary near the end of NKDLDataSize!
	tailOff := NKDLDataSize - 6
	wrOff := tailOff + uint32(len(stream))
	hdr := NKDLHeader{
		Magic:      NKDLMagic,
		Version:    NKDLVersion,
		HdrSize:    uint16(NKDLHdrSize),
		DataSize:   NKDLDataSize,
		BootGen:    3,
		WrOff:      wrOff,
		TailOff:    tailOff,
		TailMs:     1000,
		LastMs:     1900,
		EvtTotal:   10, // 1 + 5 + 1 + 1 + 2 pending
		RepPending: 2,
		RepLastMs:  2150,
		LastEvt:    uint32(NKDLEvtLens),
		LastA0:     1500,
		LastA1:     1324,
		TickKHz:    24000,
		ResumeGen:  1,
	}

	img := make([]byte, NKDLTotalSize)
	copy(img[:NKDLHdrSize], EncodeNKDLHeader(hdr))
	for i, b := range stream {
		idx := (tailOff + uint32(i)) % NKDLDataSize
		img[NKDLHdrSize+idx] = b
	}

	// 1. Offline full-image decode
	rep, err := DecodeNKDLImage(img)
	if err != nil {
		t.Fatalf("DecodeNKDLImage: %v", err)
	}
	if len(rep.Events) != 4 || rep.DecodedTotal != 10 {
		t.Fatalf("expected 4 collapsed records / 10 total events, got %d / %d (%+v)", len(rep.Events), rep.DecodedTotal, rep.Events)
	}
	if rep.Events[0].TimeMs != 1000 || rep.Events[0].Name != "BOOT" {
		t.Fatalf("event[0] mismatch: %+v", rep.Events[0])
	}
	if rep.Events[1].Count != 5 || rep.Events[1].TimeMs != 1250 || rep.Events[1].LastTimeMs != 1750 ||
		!strings.Contains(rep.Events[1].Detail, "PAL0|ZORDER") {
		t.Fatalf("event[1] GRCH1_REARM repeat mismatch: %+v", rep.Events[1])
	}
	if rep.Events[2].Name != "MF" || !strings.Contains(rep.Events[2].Detail, "defocus=-125um") {
		t.Fatalf("event[2] MF zigzag mismatch: %+v", rep.Events[2])
	}
	if rep.Events[3].Name != "LENS" || rep.Events[3].Count != 3 || rep.Events[3].LastTimeMs != 2150 ||
		!strings.Contains(rep.Events[3].Detail, "f_nom=150.0mm f_act=132.4mm") {
		t.Fatalf("event[3] LENS rep_pending mismatch: %+v", rep.Events[3])
	}

	var buf bytes.Buffer
	PrintNKDLReport(&buf, rep, 0)
	outTxt := buf.String()
	for _, want := range []string{"boot_gen=3 resume_gen=1", "GRCH1_REARM", "[x5 .. 1.750s]", "defocus=-125um", "f_act=132.4mm"} {
		if !strings.Contains(outTxt, want) {
			t.Fatalf("PrintNKDLReport missing %q:\n%s", want, outTxt)
		}
	}

	// 2. Live ReadDiagRing over AutoMaint=true maintDeadlockSession (both active-only & full 128K raw!)
	base := newFakeProbeSession()
	mbox := base.readMboxHdr()
	mbox.DiagRingVA = NKDLVA
	mbox.DiagRingSize = NKDLTotalSize
	mbox.NKDLBootGen = 3
	mbox.CfgFlags = NKNCFlagLoaded | NKNCFlagAutoProbe
	base.writeMboxHdr(mbox)
	base.writeMem(NKDLVA, img)

	sess := newMaintDeadlockSession(base, nil)
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.SensorPollInterval = time.Millisecond
	cli.DisableInitialWait = true

	liveActive, err := cli.ReadDiagRing(false)
	if err != nil || len(liveActive.Events) != 4 || liveActive.DecodedTotal != 10 || sess.maintOpen {
		t.Fatalf("ReadDiagRing(active) mismatch: err=%v evs=%d tot=%d maintOpen=%v",
			err, len(liveActive.Events), liveActive.DecodedTotal, sess.maintOpen)
	}
	liveFull, err := cli.ReadDiagRing(true)
	if err != nil || len(liveFull.RawBytes) != int(NKDLTotalSize) || !bytes.Equal(liveFull.RawBytes, img) || sess.maintOpen {
		t.Fatalf("ReadDiagRing(full) mismatch: err=%v rawLen=%d maintOpen=%v", err, len(liveFull.RawBytes), sess.maintOpen)
	}
}

func TestNKNCCfgEncodeDecodeSetAndCRCValidation(t *testing.T) {
	cfg := NewDefaultNKNCConfig()
	if !cfg.Valid || cfg.BodyLen != NKNCBodyLen || cfg.Entries[31].Key != "auto_load_probe" || cfg.Entries[31].Value != 1 {
		t.Fatalf("default NKNC mismatch: %+v", cfg)
	}
	if err := cfg.SetNKNCKey("ettr.fec", "-3"); err != nil {
		t.Fatalf("SetNKNCKey(ettr.fec=-3): %v", err)
	}
	if err := cfg.SetNKNCKey("auto_load_probe", "0"); err != nil {
		t.Fatalf("SetNKNCKey(auto_load_probe=0): %v", err)
	}
	if cfg.Entries[27].Value != -3 || cfg.Entries[27].Raw != 0xfd || cfg.Entries[31].Value != 0 {
		t.Fatalf("updated NKNC entries mismatch: fec=%+v auto=%+v", cfg.Entries[27], cfg.Entries[31])
	}

	// Write & reload from disk
	p := filepath.Join(t.TempDir(), NKNCFile)
	raw := EncodeNKNC(cfg.Body)
	if len(raw) != int(NKNCHdrSize)+int(NKNCBodyLen) {
		t.Fatalf("encoded NKNC len=%d want %d", len(raw), int(NKNCHdrSize)+int(NKNCBodyLen))
	}
	reloaded, err := DecodeNKNC(raw)
	if err != nil || reloaded.CRC32 != cfg.CRC32 || reloaded.Entries[27].Value != -3 {
		t.Fatalf("reloaded NKNC mismatch: err=%v cfg=%+v", err, reloaded)
	}

	// Corrupt CRC must fail!
	bad := append([]byte(nil), raw...)
	bad[NKNCHdrSize+5] ^= 0x01
	if _, err := DecodeNKNC(bad); err == nil || !strings.Contains(err.Error(), "CRC-32 mismatch") {
		t.Fatalf("expected CRC-32 mismatch error, got %v", err)
	}

	var buf bytes.Buffer
	PrintNKNCConfig(&buf, reloaded, p)
	if !strings.Contains(buf.String(), "ettr.fec") || !strings.Contains(buf.String(), "-3") || !strings.Contains(buf.String(), "auto_load_probe") {
		t.Fatalf("PrintNKNCConfig unexpected:\n%s", buf.String())
	}

	// NKNC v1 extended (45-byte body): verify defaults and round-trip fields 33..44 (incl. disarmed)!
	if NKNCBodyLen != 45 || len(cfg.Entries) != 45 || cfg.Entries[38].Key != "timing_slvs_guard_off" || cfg.Entries[38].Value != 0 ||
		cfg.Entries[44].Key != "disarmed" || cfg.Entries[44].Value != 0 {
		t.Fatalf("NKNC 45B defaults mismatch: len=%d guard=%+v disarm=%+v", len(cfg.Entries), cfg.Entries[38], cfg.Entries[44])
	}
	v2Sets := [][2]string{
		{"hcg_mode", "3"},
		{"black_hole_mode", "2"},
		{"alt_gain_mode", "1"},
		{"timing_mode", "2"},
		{"timing_op38_sync", "1"},
		{"timing_slvs_guard_off", "1"},
		{"disarmed", "1"},
	}
	for _, kv := range v2Sets {
		if err := cfg.SetNKNCKey(kv[0], kv[1]); err != nil {
			t.Fatalf("SetNKNCKey(%s=%s): %v", kv[0], kv[1], err)
		}
	}
	v2Raw := EncodeNKNC(cfg.Body)
	v2Dec, err := DecodeNKNC(v2Raw)
	if err != nil || v2Dec.BodyLen != 45 ||
		v2Dec.Entries[33].Value != 3 || v2Dec.Entries[34].Value != 2 ||
		v2Dec.Entries[35].Value != 1 || v2Dec.Entries[36].Value != 2 ||
		v2Dec.Entries[37].Value != 1 || v2Dec.Entries[38].Value != 1 ||
		v2Dec.Entries[44].Value != 1 {
		t.Fatalf("NKNC 45B round-trip mismatch: err=%v entries33..44=%+v", err, v2Dec.Entries[33:45])
	}

	// Backward compatibility: decode legacy 33-byte NKNMOD.CFG cleanly, then upgrade via SetNKNCKey!
	legacyBody := make([]byte, NKNCLegacyBodyLen)
	legacyBody[27] = 0xfe // signed int8(-2)
	legacyBody[31] = 1
	legacyBody[32] = 4
	legacyRaw := EncodeNKNC(legacyBody)
	if len(legacyRaw) != int(NKNCHdrSize)+33 {
		t.Fatalf("legacy 33B NKNC len=%d want %d", len(legacyRaw), int(NKNCHdrSize)+33)
	}
	legacyDec, err := DecodeNKNC(legacyRaw)
	if err != nil || legacyDec.BodyLen != 33 || len(legacyDec.Entries) != 33 ||
		legacyDec.Entries[27].Value != -2 || legacyDec.Entries[31].Value != 1 || legacyDec.Entries[32].Value != 4 {
		t.Fatalf("legacy 33B NKNC decode mismatch: err=%v cfg=%+v", err, legacyDec)
	}
	// Setting a field on a 33B legacy config upgrades body cleanly to 45B with guard=0 & disarmed=0!
	if err := legacyDec.SetNKNCKey("timing_mode", "1"); err != nil {
		t.Fatalf("upgrade legacy NKNC SetNKNCKey(timing_mode=1): %v", err)
	}
	if legacyDec.BodyLen != 45 || legacyDec.Entries[36].Value != 1 || legacyDec.Entries[38].Value != 0 || legacyDec.Entries[44].Value != 0 {
		t.Fatalf("upgraded legacy NKNC mismatch: bodyLen=%d timing=%+v guard=%+v disarm=%+v",
			legacyDec.BodyLen, legacyDec.Entries[36], legacyDec.Entries[38], legacyDec.Entries[44])
	}

	// Reject invalid body_len < 33!
	tooShort := EncodeNKNC(make([]byte, 32))
	if _, err := DecodeNKNC(tooShort); err == nil {
		t.Fatal("expected body_len=32 (< 33) to be rejected")
	}
}

func TestNKDLCHShot6WordAndRXSDESMismatchEvents(t *testing.T) {
	if NKDLEventName(NKDLEvtCHShotTS) != "CH_SHOT_TS" || NKDLEventName(NKDLEvtCHShotVD) != "CH_SHOT_VD" {
		t.Fatalf("unexpected CH_SHOT event names: %q %q", NKDLEventName(NKDLEvtCHShotTS), NKDLEventName(NKDLEvtCHShotVD))
	}
	w0 := uint64(3 | (4 << 8) | (33 << 12) | (1 << 20) | (2 << 21) | (10 << 24))
	w1 := uint64(18000 | (6000 << 16))
	d16 := FormatNKDLEventDetail(NKDLEvtCHShot, w0, w1)
	for _, want := range []string{"shot=3", "x24=4", "x26=10", "cur_ms=33", "ac69=1", "bf=0x2", "f52=18000us", "afc=6000us"} {
		if !strings.Contains(d16, want) {
			t.Fatalf("CH_SHOT detail missing %q: %s", want, d16)
		}
	}
	w2 := uint64(1200 | (450 << 16))
	w3 := uint64(28000 | (15000 << 16))
	d1c := FormatNKDLEventDetail(NKDLEvtCHShotTS, w2, w3)
	for _, want := range []string{"prep=1200us", "sched=450us", "since_exp=28000us", "sro_done=15000us"} {
		if !strings.Contains(d1c, want) {
			t.Fatalf("CH_SHOT_TS detail missing %q: %s", want, d1c)
		}
	}
	w4 := uint64(2100 | (33368 << 16))
	w5 := uint64(5 | (2 << 8) | (9 << 12) | (12 << 24))
	d1d := FormatNKDLEventDetail(NKDLEvtCHShotVD, w4, w5)
	for _, want := range []string{"fire_lat=2100us", "exp_dt=33368us", "cnt0=5", "fe_q=2", "par_skips=9", "afc_ms=12"} {
		if !strings.Contains(d1d, want) {
			t.Fatalf("CH_SHOT_VD detail missing %q: %s", want, d1d)
		}
	}
	dmm := FormatNKDLEventDetail(NKDLEvtHWErr, 7, (2344<<16)|2756)
	if !strings.Contains(dmm, "RX_SDES_MISMATCH") || !strings.Contains(dmm, "rx_h=2344") || !strings.Contains(dmm, "sdes_h=2756") {
		t.Fatalf("HW_ERR RX_SDES_MISMATCH detail unexpected: %s", dmm)
	}
}
