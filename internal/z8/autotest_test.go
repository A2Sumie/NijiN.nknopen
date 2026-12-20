// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

func makeBox(typ string, body []byte) []byte {
	out := make([]byte, 8+len(body))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
	copy(out[4:8], typ)
	copy(out[8:], body)
	return out
}

func makeSyntheticSDRHEIF(hlg bool) []byte {
	ftypBody := append([]byte("heic\x00\x00\x00\x00"), []byte("mif1heic")...)
	ftyp := makeBox("ftyp", ftypBody)

	// hvcC: Main 10 (profile=2) + 10-bit luma/chroma (bitDepthMinus8=2)
	hvccBody := make([]byte, 23)
	hvccBody[0] = 1
	hvccBody[1] = 2 // Main 10
	hvccBody[16] = 0xF8 | 2
	hvccBody[17] = 0xF8 | 2
	hvcc := makeBox("hvcC", hvccBody)

	var colr []byte
	if hlg {
		// nclx: primaries=9 (BT.2020), transfer=18 (HLG), matrix=9, full=0
		nclx := []byte{'n', 'c', 'l', 'x', 0, 9, 0, 18, 0, 9, 0}
		colr = makeBox("colr", nclx)
	} else {
		// rICC Adobe RGB profile (e.g. 492 B)
		ricc := append([]byte("rICC"), bytes.Repeat([]byte{0x41}, 492)...)
		colr = makeBox("colr", ricc)
	}

	ipco := makeBox("ipco", append(hvcc, colr...))
	iprp := makeBox("iprp", ipco)
	metaBody := append([]byte{0, 0, 0, 0}, iprp...) // FullBox header
	meta := makeBox("meta", metaBody)
	return append(ftyp, meta...)
}

func makeSyntheticMOV(rotDeg int, codec string, withLog3G10 bool) []byte {
	ftyp := makeBox("ftyp", []byte("qt  \x20\x05\x03\x00qt  "))

	// tkhd v0 (84 B body): matrix at +40..+76, width at +76, height at +80.
	tkhdBody := make([]byte, 84)
	be := binary.BigEndian
	var mat [9]int32
	switch rotDeg {
	case 90:
		mat = [9]int32{0, 0x00010000, 0, -0x00010000, 0, 0, 0, 0, 0x40000000}
	case 270:
		mat = [9]int32{0, -0x00010000, 0, 0x00010000, 0, 0, 0, 0, 0x40000000}
	default:
		mat = [9]int32{0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000}
	}
	for i, v := range mat {
		be.PutUint32(tkhdBody[40+i*4:44+i*4], uint32(v))
	}
	be.PutUint32(tkhdBody[76:80], 8256<<16)
	be.PutUint32(tkhdBody[80:84], 5504<<16)
	tkhd := makeBox("tkhd", tkhdBody)

	// VisualSampleEntry (78 B fixed header + colr + avcC child boxes)
	colr := makeBox("colr", []byte{'n', 'c', 'l', 'c', 0, 1, 0, 1, 0, 1})
	avcc := makeBox("avcC", []byte{1, 0x64, 0, 0x33, 0xFF, 0xE1, 0x00, 0x10})
	sampleEntryBody := make([]byte, 78)
	sampleEntryBody = append(sampleEntryBody, colr...)
	sampleEntryBody = append(sampleEntryBody, avcc...)
	sampleEntry := makeBox(codec, sampleEntryBody)
	stsdBody := make([]byte, 8)
	be.PutUint32(stsdBody[4:8], 1) // 1 entry
	stsdBody = append(stsdBody, sampleEntry...)
	stsd := makeBox("stsd", stsdBody)
	stbl := makeBox("stbl", stsd)
	minf := makeBox("minf", stbl)
	mdia := makeBox("mdia", minf)
	trak := makeBox("trak", append(tkhd, mdia...))

	moovChildren := trak
	if withLog3G10 {
		tag := "com.red.rwg.log3g10"
		keyEnt := make([]byte, 8+len(tag))
		be.PutUint32(keyEnt[0:4], uint32(len(keyEnt)))
		copy(keyEnt[4:8], "mdta")
		copy(keyEnt[8:], tag)
		keysBody := make([]byte, 8)
		be.PutUint32(keysBody[4:8], 1)
		keysBody = append(keysBody, keyEnt...)
		metaBody := append([]byte{0, 0, 0, 0}, makeBox("keys", keysBody)...)
		moovChildren = append(moovChildren, makeBox("meta", metaBody)...)
	}
	moov := makeBox("moov", moovChildren)
	return append(ftyp, moov...)
}

func makeSyntheticNEF() []byte {
	// Little-endian TIFF with IFD0 (Make, Model, Orientation, ExifIFD) + ExifIFD (ISO, UserComment).
	buf := make([]byte, 512)
	le := binary.LittleEndian
	copy(buf[0:4], []byte{'I', 'I', 0x2A, 0x00})
	le.PutUint32(buf[4:8], 8) // IFD0 at offset 8

	// IFD0: 4 entries
	le.PutUint16(buf[8:10], 4)
	writeEnt := func(off int, tag, typ uint16, cnt, val uint32) {
		le.PutUint16(buf[off:off+2], tag)
		le.PutUint16(buf[off+2:off+4], typ)
		le.PutUint32(buf[off+4:off+8], cnt)
		le.PutUint32(buf[off+8:off+12], val)
	}
	copy(buf[200:], "NIKON CORPORATION\x00")
	copy(buf[230:], "NIKON Z 8\x00")
	writeEnt(10, 0x0100, 4, 1, 8256)        // ImageWidth
	writeEnt(22, 0x010F, 2, 18, 200)        // Make
	writeEnt(34, 0x0110, 2, 10, 230)        // Model
	writeEnt(46, 0x8769, 4, 1, 300)         // ExifIFD at 300

	// ExifIFD at 300: 2 entries
	le.PutUint16(buf[300:302], 2)
	writeEnt(302, 0x8827, 3, 1, 800)        // ISO 800
	uc := "ASCII\x00\x00\x00NKN_ALT_PAIR=1"
	copy(buf[360:], uc)
	writeEnt(314, 0x9286, 7, uint32(len(uc)), 360) // UserComment
	return buf
}

func TestInspectMediaBytesHIFMOVNEF(t *testing.T) {
	// 1. SDR HEIF with Adobe RGB rICC + Main10 hvcC (no HLG transfer=18)
	hif := InspectMediaBytes("DSC_0001.HIF", makeSyntheticSDRHEIF(false))
	if hif.Container != "HEIF" || !hif.IsSDRHEIF || !hif.HasRICC || hif.RICCSize != 492 || !hif.IsHEVCMain10 || hif.HasHLGTransfer {
		t.Fatalf("SDR HEIF inspection failed: %+v", hif)
	}
	// 2. HLG HEIF (transfer=18) must NOT be flagged as SDR HEIF!
	hlg := InspectMediaBytes("DSC_0002.HIF", makeSyntheticSDRHEIF(true))
	if !hlg.HasHLGTransfer || hlg.IsSDRHEIF {
		t.Fatalf("HLG HEIF misclassified: %+v", hlg)
	}
	// 3. OpenGate 8.3K 3:2 Portrait 90 deg ProRes 422 MOV with RED Log3G10 mdta + avcC
	mov := InspectMediaBytes("DSC_0003.MOV", makeSyntheticMOV(90, "apcn", true))
	if mov.Container != "ISOBMFF" || mov.VideoWidth != 8256 || mov.VideoHeight != 5504 ||
		mov.RotationDeg != 90 || !mov.HasRedLog3G10 || !mov.HasAVCC || mov.AVCSPSLen != 16 {
		t.Fatalf("MOV inspection failed: %+v", mov)
	}
	if len(mov.VideoCodecs) != 1 || mov.VideoCodecs[0] != "apcn" {
		t.Fatalf("MOV codec mismatch: %+v", mov.VideoCodecs)
	}
	// 4. NEF TIFF + EXIF
	nef := InspectMediaBytes("DSC_0004.NEF", makeSyntheticNEF())
	if !nef.ValidTIFF || nef.VideoWidth != 8256 || nef.Model != "NIKON Z 8" || !nef.ExifFound || nef.ExifISO != 800 || nef.ExifUserComm != "NKN_ALT_PAIR=1" {
		t.Fatalf("NEF inspection failed: %+v", nef)
	}
}

func TestOTASyncPlanAndApplyOrder(t *testing.T) {
	sess := newUSBDebugMockSession(true)
	cli := NewProbeClientMaint(sess, &cmds.Builder{}, true)
	cli.PollInterval = time.Millisecond
	cli.DisableInitialWait = true

	// Build fresh local NKNPROBE.BIN and NKNMOD.BIN containers in a temp distDir.
	distDir := t.TempDir()
	probePayload := bytes.Repeat([]byte{0x1F, 0x20, 0x03, 0xD5}, 256) // 1 KiB NOPs
	probeBin, err := BuildNKNContainerWithTag(probePayload, NKNProbeLoadVA, NKNProbeMaxSize, 0, 0, "261214P")
	if err != nil {
		t.Fatalf("BuildNKNContainer(probe): %v", err)
	}
	modPayload := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 512) // 2 KiB RETs
	modBin, err := BuildNKNContainerWithTag(modPayload, NKNModLoadVA, NKNModMaxPayload, 0, 0, "261214M")
	if err != nil {
		t.Fatalf("BuildNKNContainer(mod): %v", err)
	}
	if err := os.WriteFile(filepath.Join(distDir, NKNProbeFileName), probeBin, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, NKNModFileName), modBin, 0o644); err != nil {
		t.Fatal(err)
	}

	plan, err := CheckOTASync(cli, distDir, 'A')
	if err != nil {
		t.Fatalf("CheckOTASync: %v", err)
	}
	if !plan.NeedProbe || !plan.NeedMod || plan.UpToDate() {
		t.Fatalf("expected both Probe and Mod outdated: %+v", plan)
	}

	plan.ReloadDelay = time.Millisecond
	if err := ApplyOTASync(cli, plan, nil); err != nil {
		t.Fatalf("ApplyOTASync: %v", err)
	}
	if plan.ProbePush == nil || !plan.ProbePush.ReloadVerified || plan.ModPush == nil || !plan.ModPush.ReloadVerified {
		t.Fatalf("OTA sync pushes not verified: probe=%+v mod=%+v", plan.ProbePush, plan.ModPush)
	}

	// Re-check must now report UpToDate()!
	plan2, err := CheckOTASync(cli, distDir, 'A')
	if err != nil || !plan2.UpToDate() {
		t.Fatalf("expected UpToDate after sync: err=%v plan=%+v", err, plan2)
	}
}

// autoTestMockSession wraps usbDebugMockSession and adds standard camera capture
// (0x9207, 0x920A, 0x920B, 0x941C, 0x1004/0x1007/0x1008/0x1009) + NKLC snapshot support.
type autoTestMockSession struct {
	*usbDebugMockSession
	latestHEIF  []byte
	shootCalls  int
	movieStarts int
	movieStops  int
	liveCtxRaw  []byte
}

func newAutoTestMockSession() *autoTestMockSession {
	base := newUSBDebugMockSession(true)
	// Build a minimal valid NKLC binary for LiveCtxSnap() forensic dumps.
	nklc := EncodeLiveCtx(NKLCHeader{
		Magic:    NKLCMagic,
		Version:  NKLCVersion,
		HdrSize:  NKLCHdrSize,
		BuildTag: "261214H",
		CNTFRQHz: 24000000,
	}, nil)
	return &autoTestMockSession{
		usbDebugMockSession: base,
		latestHEIF:          makeSyntheticSDRHEIF(false),
		liveCtxRaw:          nklc,
	}
}

func (a *autoTestMockSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case OpInitiateCaptureRecMedia:
		a.shootCalls++
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case OpStartMovieRecInCard:
		a.movieStarts++
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case OpEndMovieRecInCard:
		a.movieStops++
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case OpGetEventEx:
		return transport.Result{
			OK:   true,
			Code: ptp.RCOK,
			Data: encodeEventExPacket(PTPEventEx{Code: EvtMovieRecordComplete}),
		}, nil
	case ptp.OCGetStorageIDs:
		return transport.Result{OK: true, Code: ptp.RCOK, Data: encodePTPU32Array(0x00010001)}, nil
	case ptp.OCGetObjectHandles:
		return transport.Result{OK: true, Code: ptp.RCOK, Data: encodePTPU32Array(0x10000010)}, nil
	case ptp.OCGetObjectInfo:
		info := CardMediaObject{StorageID: 0x00010001, FormatCode: ObjFmtHEIF, Size: uint32(len(a.latestHEIF)), Filename: "DSC_9001.HIF"}
		return transport.Result{OK: true, Code: ptp.RCOK, Data: EncodePTPObjectInfo(info)}, nil
	case ptp.OCGetObject:
		return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), a.latestHEIF...)}, nil
	case NKNPTPOpIn:
		if len(c.Wire.Params) > 0 && c.Wire.Params[0] == NKNPTPInLiveCtx {
			params := []uint32{uint32(len(a.liveCtxRaw))}
			eff, ok := ptp.CheckResponse(NKNPTPOpIn, ptp.RCOK, params, false)
			return transport.Result{OK: ok, Code: eff, Params: params, Data: append([]byte(nil), a.liveCtxRaw...)}, nil
		}
	}
	return a.usbDebugMockSession.Exec(c)
}

func TestRunAutoTestFullPassAndCrashFailPath(t *testing.T) {
	// 1. Suite alias resolution.
	allSuites, err := ResolveAutoTestSuites("all")
	if err != nil || len(allSuites) != len(AllAutoTestSuites) {
		t.Fatalf("ResolveAutoTestSuites(all) = (%v, %v)", allSuites, err)
	}
	if _, err := ResolveAutoTestSuites("nonexistent"); err == nil {
		t.Fatal("expected error for unknown suite")
	}

	// 2. Full pass path with media pull on heif + timing + opengate + rollback + report JSON!
	sess := newAutoTestMockSession()
	sess.modState.Cfg[30] = 2 // pre-existing user setting that MUST be restored after autotest!
	b := &cmds.Builder{}
	cli := NewProbeClientMaint(sess, b, true)
	cli.PollInterval = time.Millisecond
	cli.SensorPollInterval = time.Millisecond
	cli.DisableInitialWait = true

	outDir := t.TempDir()
	rep, err := RunAutoTest(sess, b, cli, AutoTestOpts{
		Suite:         "smoke,heif,timing,opengate,rollback",
		OutDir:        outDir,
		PullMedia:     true,
		MovieDuration: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunAutoTest(pass): %v", err)
	}
	if !rep.AllPassed || rep.PassedCount != 5 || rep.FailedCount != 0 || !rep.SnapshotRestored {
		t.Fatalf("RunAutoTest(pass) unexpected: %+v", rep)
	}
	if sess.modState.Cfg[30] != 2 {
		t.Fatalf("pre-test config was NOT restored: cfg[30]=%d want 2", sess.modState.Cfg[30])
	}
	if sess.shootCalls != 1 || sess.movieStarts != 1 || sess.movieStops != 1 {
		t.Fatalf("capture counts unexpected: shoot=%d movStart=%d movStop=%d", sess.shootCalls, sess.movieStarts, sess.movieStops)
	}
	// Verify HEIF media inspection ran on the heif case.
	if rep.Cases[1].MediaInspect == nil || !rep.Cases[1].MediaInspect.IsSDRHEIF {
		t.Fatalf("heif case missing verified SDR HEIF inspection: %+v", rep.Cases[1])
	}
	if rep.ReportPath == "" {
		t.Fatal("autotest_report.json was not written")
	}
	if _, statErr := os.Stat(rep.ReportPath); statErr != nil {
		t.Fatalf("autotest_report.json missing on disk: %v", statErr)
	}
	var tableBuf bytes.Buffer
	PrintAutoTestReport(&tableBuf, rep)
	if !strings.Contains(tableBuf.String(), "PASS") || !strings.Contains(tableBuf.String(), "heif") {
		t.Fatalf("PrintAutoTestReport unexpected:\n%s", tableBuf.String())
	}

	// 3. Crash-detection fail path: inject EL1 crash when `bheq` runs -> MUST fail immediately,
	//    dump NKCR + LIVE_CTX forensics to OutDir, halt remaining suites, and STILL restore snapshot!
	sess2 := newAutoTestMockSession()
	sess2.modState.Cfg[30] = 1
	sess2.onModCtl = func(subOp uint32, _ uint16, _, _ uint32) {
		if subOp == NKNMCtlOpSetBatch {
			sess2.healthReport.NKCRCrashCount++
		}
	}
	cli2 := NewProbeClientMaint(sess2, b, true)
	cli2.PollInterval = time.Millisecond
	cli2.DisableInitialWait = true

	crashOut := t.TempDir()
	rep2, err := RunAutoTest(sess2, b, cli2, AutoTestOpts{
		Suite:     "bheq,vlog",
		OutDir:    crashOut,
		NoCapture: true,
	})
	if err != nil {
		t.Fatalf("RunAutoTest(crash) returned top-level error: %v", err)
	}
	if rep2.AllPassed || rep2.FailedCount != 1 || len(rep2.Cases) != 1 {
		t.Fatalf("expected immediate halt after 1 crash failure, got %+v", rep2)
	}
	if !strings.Contains(rep2.Cases[0].Error, "NEW EL1 CRASH") || rep2.Cases[0].CrashDelta != 1 {
		t.Fatalf("expected EL1 crash error on case[0], got %+v", rep2.Cases[0])
	}
	if len(rep2.Cases[0].ForensicFiles) != 2 {
		t.Fatalf("expected 2 forensic dump files (NKCR + LIVE_CTX), got %v", rep2.Cases[0].ForensicFiles)
	}
	if !rep2.SnapshotRestored || sess2.modState.Cfg[30] != 1 {
		t.Fatalf("snapshot MUST still be restored after crash! restored=%v cfg[30]=%d", rep2.SnapshotRestored, sess2.modState.Cfg[30])
	}
}
