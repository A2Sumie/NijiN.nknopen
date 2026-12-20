// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

type recordedOp struct {
	code    uint16
	params  []uint32
	data    []byte
	wpdCmd0 propkey.CmdKey
}

type mockCamSession struct {
	props        map[uint32][]byte
	ops          []recordedOp
	events       [][]byte
	eventIdx     int
	objects      map[uint32][]byte
	lvPayload    []byte
	failOp       uint16
	failOpOnCall int
	opCounts     map[uint16]int
}

func newMockCamSession() *mockCamSession {
	u8 := func(v uint8) []byte { return []byte{v} }
	u16 := func(v uint16) []byte {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], v)
		return b[:]
	}
	u32 := func(v uint32) []byte {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		return b[:]
	}
	neg333 := int16(-333)
	return &mockCamSession{
		props: map[uint32][]byte{
			PropExposureProgramMode:  u16(1),               // M
			PropExposureIndex:        u16(400),             // ISO 400
			PropNikonShutterSpeed:    u32((1 << 16) | 250), // 1/250
			PropFNumber:              u16(280),             // f/2.8
			PropExposureBiasComp:     u16(uint16(neg333)),  // -0.33 EV
			PropWhiteBalance:         u16(0x0002),          // Auto
			PropExposureMeteringMode: u16(0x0003),          // Matrix
			PropStillCaptureMode:     u16(0x0002),          // CH
			PropCLSpeedFps:           u8(5),                // 5 fps
			PropCHSpeedFps:           u8(20),               // 20 fps
			PropBurstNumber:          u16(10),              // 10 frames
			PropCompressionSetting:   u8(7),                // RAW
			PropRawCompression:       u8(0),                // Lossless
			PropFocusMode:            u16(0x8011),          // AF-C
			PropStillAfModeSelect:    u8(1),                // AF-C
			PropStillAfAreaMode:      u16(0x8012),          // 3D-Tracking
			PropStillAfSubjectDetect: u8(5),                // Birds
			PropStillVR:              u8(2),                // Sport
			PropMovVR:                u8(100),              // Same
			PropMovElectronicVR:      u8(1),                // On
			PropLensOpticalVRSwitch:  u8(1),                // On
			PropSynchroVRStatus:      u8(3),                // SportSynchro
			PropLensCurrentFocusPos:  u32(0x00001234),      // FocusPos
		},
		objects:  map[uint32][]byte{},
		opCounts: map[uint16]int{},
	}
}

func (m *mockCamSession) Close() error { return nil }

func (m *mockCamSession) Exec(c cmds.Command) (transport.Result, error) {
	var cmd0 propkey.CmdKey
	if len(c.Msg.Calls) > 0 {
		cmd0 = c.Msg.Calls[0].Cmd
	}
	rec := recordedOp{
		code:    c.Wire.Code,
		params:  append([]uint32(nil), c.Wire.Params...),
		data:    append([]byte(nil), c.Data...),
		wpdCmd0: cmd0,
	}
	m.ops = append(m.ops, rec)
	m.opCounts[c.Wire.Code]++

	if m.failOp != 0 && c.Wire.Code == m.failOp && (m.failOpOnCall == 0 || m.opCounts[c.Wire.Code] == m.failOpOnCall) {
		return transport.Result{OK: false, Code: ptp.RCGeneralError}, nil
	}

	switch c.Wire.Code {
	case ptp.OCGetDevicePropValue, OpGetDevicePropValueEx:
		code := c.Wire.Params[0]
		if c.Wire.Code == ptp.OCGetDevicePropValue && code > 0xFFFF {
			return transport.Result{OK: false, Code: ptp.RCParameterNotSupported}, nil
		}
		if v, ok := m.props[code]; ok {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), v...)}, nil
		}
		return transport.Result{OK: false, Code: ptp.RCDevicePropNotSupported}, nil
	case ptp.OCSetDevicePropValue, OpSetDevicePropValueEx:
		code := c.Wire.Params[0]
		if c.Wire.Code == ptp.OCSetDevicePropValue && code > 0xFFFF {
			return transport.Result{OK: false, Code: ptp.RCParameterNotSupported}, nil
		}
		m.props[code] = append([]byte(nil), c.Data...)
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case OpGetEventEx:
		var ev []byte
		if m.eventIdx < len(m.events) {
			ev = m.events[m.eventIdx]
			m.eventIdx++
		} else {
			ev = make([]byte, 4)
		}
		return transport.Result{OK: true, Code: ptp.RCOK, Data: ev}, nil
	case ptp.OCGetObject:
		h := c.Wire.Params[0]
		if obj, ok := m.objects[h]; ok {
			return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), obj...)}, nil
		}
		return transport.Result{OK: false, Code: 0x2009}, nil
	case OpGetLiveViewImageEx:
		return transport.Result{OK: true, Code: ptp.RCOK, Data: append([]byte(nil), m.lvPayload...)}, nil
	default:
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	}
}

func TestCamCtrlParsersAndFormatters(t *testing.T) {
	shutterCases := []struct {
		in   string
		want uint32
	}{
		{"1/250", (1 << 16) | 250},
		{"1/32000", (1 << 16) | 32000},
		{"0.5", (1 << 16) | 2},
		{"0.4", (10 << 16) | 25},
		{"1.3", (13 << 16) | 10},
		{"2", (2 << 16) | 1},
		{"bulb", 0xFFFFFFFF},
		{"time", 0xFFFFFFFD},
	}
	for _, tc := range shutterCases {
		got, err := ParseShutterSpeed(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseShutterSpeed(%q) = (0x%08x, %v), want 0x%08x", tc.in, got, err, tc.want)
		}
	}
	if s := FormatShutterSpeed((1 << 16) | 250); s != "1/250" {
		t.Fatalf("FormatShutterSpeed(1/250) = %q", s)
	}
	if s := FormatShutterSpeed(0xFFFFFFFF); s != "Bulb" {
		t.Fatalf("FormatShutterSpeed(Bulb) = %q", s)
	}

	if v, err := ParseAperture("f/2.8"); err != nil || v != 280 {
		t.Fatalf("ParseAperture(f/2.8) = (%d, %v)", v, err)
	}
	if v, err := ParseExpCompEV("-0.3"); err != nil || v != -333 {
		t.Fatalf("ParseExpCompEV(-0.3) = (%d, %v)", v, err)
	}
	if v, err := ParseExpCompEV("+1.7"); err != nil || v != 1666 {
		t.Fatalf("ParseExpCompEV(+1.7) = (%d, %v)", v, err)
	}
	if v, err := ParseReleaseMode("C120"); err != nil || v != 0x8178 {
		t.Fatalf("ParseReleaseMode(C120) = (0x%04x, %v)", v, err)
	}
	if v, err := ParseAfAreaMode("wide-c2"); err != nil || v != 0x801F {
		t.Fatalf("ParseAfAreaMode(wide-c2) = (0x%04x, %v)", v, err)
	}
	if v, err := ParseMovVR("same"); err != nil || v != 100 {
		t.Fatalf("ParseMovVR(same) = (%d, %v)", v, err)
	}
	if x, y, err := ParseXYPair("512,340"); err != nil || x != 512 || y != 340 {
		t.Fatalf("ParseXYPair = (%d,%d,%v)", x, y, err)
	}
}

func TestReadCameraStatusAndApplySettings(t *testing.T) {
	cam := newMockCamSession()
	b := &cmds.Builder{}

	st, err := ReadCameraStatus(cam, b, true)
	if err != nil {
		t.Fatalf("ReadCameraStatus failed: %v", err)
	}
	if len(cam.ops) == 0 || cam.ops[0].code != OpChangeCameraMode || cam.ops[0].params[0] != 1 {
		t.Fatalf("expected 0x90C2(1) first, got %+v", cam.ops[0])
	}
	if st.ExposureMode != "M" || st.ISO != 400 || st.Shutter != "1/250" || st.Aperture != "f/2.8" ||
		st.ReleaseMode != "CH" || st.CLFps != 5 || st.CHFps != 20 || st.BurstNumber != 10 ||
		st.Compression != "RAW" || st.RawComp != "Lossless" || st.FocusMode != "AF-C" ||
		st.StillAfMode != "AF-C" || st.AfArea != "3D-Tracking" || st.Subject != "Birds" ||
		st.StillVR != "Sport" || st.MovVR != "SameAsPhoto" || st.MovEVR != "On" ||
		st.LensVR != "On" || st.SynchroVR != "SportSynchro" || st.FocusPosition != 0x1234 ||
		len(st.ReadErrors) != 0 {
		t.Fatalf("unexpected CameraStatus: %+v", st)
	}
	// Confirm 32-bit props used 0x943B with WPD CmdDataToRead!
	var saw943BSubject, saw943BFocus bool
	for _, op := range cam.ops {
		if op.code == OpGetDevicePropValueEx {
			if op.wpdCmd0 != propkey.CmdDataToRead {
				t.Fatalf("0x943B must use WPD CmdDataToRead, got %v", op.wpdCmd0)
			}
			if op.params[0] == PropStillAfSubjectDetect {
				saw943BSubject = true
			}
			if op.params[0] == PropLensCurrentFocusPos {
				saw943BFocus = true
			}
		}
	}
	if !saw943BSubject || !saw943BFocus {
		t.Fatalf("missing 0x943B reads: subject=%v focus=%v", saw943BSubject, saw943BFocus)
	}

	// Now apply a full batch of settings including 32-bit 0x0001D005 (0x943C), VR 0xD138, and --kelvin auto-WB.
	cam.ops = nil
	mode := uint16(3)          // A
	iso := uint16(64)          // ISO 64
	shutter := uint32(0x101f4) // 1/500
	ap := uint16(180)          // f/1.8
	ev := int16(666)           // +0.67 EV
	kelvin := uint16(5600)     // 5600K (should auto-set WB=0x8012 first!)
	meter := uint16(0x8010)    // Highlight
	drive := uint16(0x811E)    // C30
	cl := uint8(8)
	ch := uint8(15)
	burst := uint16(25)
	comp := uint8(12)     // RAW+JPEG-Fine
	rawc := uint8(3)      // HE*
	afm := uint8(0)       // AF-S
	afa := uint16(0x8018) // Wide-S
	subj := uint8(2)      // People (32-bit 0x0001D005 -> MUST use 0x943C!)
	vr := uint8(1)        // Normal (0xD138)
	mvr := uint8(2)       // Sport (0xD1F9)
	mevr := uint8(0)      // Off (0xD314)

	applied, err := ApplyCameraSettings(cam, b, CameraSettings{
		ExposureMode: &mode, ISO: &iso, Shutter: &shutter, Aperture: &ap, ExpComp: &ev,
		Kelvin: &kelvin, Metering: &meter, ReleaseMode: &drive, CLFps: &cl, CHFps: &ch,
		BurstNumber: &burst, Compression: &comp, RawComp: &rawc, AfMode: &afm, AfArea: &afa,
		Subject: &subj, StillVR: &vr, MovVR: &mvr, MovEVR: &mevr,
	})
	if err != nil {
		t.Fatalf("ApplyCameraSettings failed: %v", err)
	}
	if len(applied) != 20 { // 19 fields + auto WB=Kelvin
		t.Fatalf("applied count = %d, want 20", len(applied))
	}

	var saw943CSubj, sawD138VR, sawWBKelvin, sawD01EKelvin bool
	for _, op := range cam.ops {
		if op.wpdCmd0 != propkey.CmdDataToWrite {
			t.Fatalf("setter op 0x%04x must use WPD CmdDataToWrite, got %v", op.code, op.wpdCmd0)
		}
		if op.code == OpSetDevicePropValueEx && op.params[0] == PropStillAfSubjectDetect && len(op.data) == 1 && op.data[0] == 2 {
			saw943CSubj = true
		}
		if op.code == ptp.OCSetDevicePropValue && op.params[0] == PropStillVR && len(op.data) == 1 && op.data[0] == 1 {
			sawD138VR = true
		}
		if op.code == ptp.OCSetDevicePropValue && op.params[0] == PropWhiteBalance && binary.LittleEndian.Uint16(op.data) == 0x8012 {
			sawWBKelvin = true
		}
		if op.code == ptp.OCSetDevicePropValue && op.params[0] == PropWbColorTemp && binary.LittleEndian.Uint16(op.data) == 5600 {
			sawD01EKelvin = true
		}
	}
	if !saw943CSubj || !sawD138VR || !sawWBKelvin || !sawD01EKelvin {
		t.Fatalf("missing expected writes: 943C=%v D138=%v wbK=%v d01e=%v", saw943CSubj, sawD138VR, sawWBKelvin, sawD01EKelvin)
	}
}

func TestShootSingleCardAndSDRAM(t *testing.T) {
	b := &cmds.Builder{}

	// Card with AF (p1=-2, p2=0)
	cam := newMockCamSession()
	res, err := Shoot(cam, b, ShootOptions{Media: "card", WithAF: true})
	if err != nil || res.Media != "card" || !res.WithAF {
		t.Fatalf("Shoot card failed: %+v err=%v", res, err)
	}
	if len(cam.ops) != 1 || cam.ops[0].code != OpInitiateCaptureRecMedia ||
		cam.ops[0].params[0] != 0xFFFFFFFE || cam.ops[0].params[1] != 0 {
		t.Fatalf("unexpected card shoot op: %+v", cam.ops)
	}

	// SDRAM no-AF + auto-pull + file save
	cam2 := newMockCamSession()
	fakeNEF := append([]byte{'I', 'I', 0x2a, 0x00}, bytes.Repeat([]byte{0x77}, 256)...)
	cam2.events = [][]byte{encodeEventEx(0xC101, 0x3b000101)}
	cam2.objects[0x3b000101] = fakeNEF
	outNEF := filepath.Join(t.TempDir(), "shot.nef")
	res2, err := Shoot(cam2, b, ShootOptions{
		Media:     "sdram",
		WithAF:    false,
		OutPath:   outNEF,
		SDRAMOpts: SDRAMCaptureOptions{Timeout: time.Second, PollInterval: time.Millisecond},
	})
	if err != nil || res2.SDRAM == nil || !res2.SDRAM.ValidTIFFHeader {
		t.Fatalf("Shoot sdram failed: %+v err=%v", res2, err)
	}
	got, err := os.ReadFile(outNEF)
	if err != nil || !bytes.Equal(got, fakeNEF) {
		t.Fatalf("saved NEF mismatch: err=%v len=%d", err, len(got))
	}
}

func TestBurstHoldGripAndDeferSafety(t *testing.T) {
	b := &cmds.Builder{}

	// 1. Timed 0x9207(0x10, SDRAM) + 0x920C(0, 0) + multi-frame SDRAM drain
	cam := newMockCamSession()
	nef1 := append([]byte{'I', 'I', 0x2a, 0x00}, bytes.Repeat([]byte{0x11}, 64)...)
	nef2 := append([]byte{'I', 'I', 0x2a, 0x00}, bytes.Repeat([]byte{0x22}, 64)...)
	cam.objects[0x3b000001] = nef1
	cam.objects[0x3b000002] = nef2
	// Pack 2 x 0xC101 (8B each: u16 code + u16 np=1 + u32 param) followed by 0xC102 CaptureCompleteRecInSdram
	evBatch := make([]byte, 4+3*8)
	binary.LittleEndian.PutUint32(evBatch[0:4], 3)
	// ev 0: C101 handle 1
	binary.LittleEndian.PutUint16(evBatch[4:6], 0xC101)
	binary.LittleEndian.PutUint16(evBatch[6:8], 1)
	binary.LittleEndian.PutUint32(evBatch[8:12], 0x3b000001)
	// ev 1: C101 handle 2
	binary.LittleEndian.PutUint16(evBatch[12:14], 0xC101)
	binary.LittleEndian.PutUint16(evBatch[14:16], 1)
	binary.LittleEndian.PutUint32(evBatch[16:20], 0x3b000002)
	// ev 2: C102 complete
	binary.LittleEndian.PutUint16(evBatch[20:22], 0xC102)
	binary.LittleEndian.PutUint16(evBatch[22:24], 1)
	binary.LittleEndian.PutUint32(evBatch[24:28], 0)
	cam.events = [][]byte{evBatch}

	outDir := t.TempDir()
	res, err := RunBurst(cam, b, BurstOptions{
		DriveMode:    "C30",
		Duration:     time.Millisecond,
		Media:        "sdram",
		OutDir:       outDir,
		DrainTimeout: time.Second,
		PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunBurst timed+sdram failed: %v", err)
	}
	if !res.StoppedOK || len(res.SDRAMFrames) != 2 {
		t.Fatalf("unexpected burst result: %+v", res)
	}
	for _, fn := range []string{"burst_0001.nef", "burst_0002.nef"} {
		if _, err := os.Stat(filepath.Join(outDir, fn)); err != nil {
			t.Fatalf("missing burst frame %s: %v", fn, err)
		}
	}

	// 2. Failure mid-burst MUST STILL send 0x920C(0, 0) in defer!
	camFail := newMockCamSession()
	_, err = RunBurst(camFail, b, BurstOptions{
		DriveMode: "CH",
		Duration:  time.Millisecond,
		Media:     "card",
		AfterStartHook: func() error {
			return errors.New("injected mid-burst failure")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "injected mid-burst failure") {
		t.Fatalf("expected injected error, got %v", err)
	}
	var saw920C bool
	for _, op := range camFail.ops {
		if op.code == OpTerminateCapture && len(op.params) == 2 && op.params[0] == 0 && op.params[1] == 0 {
			saw920C = true
		}
	}
	if !saw920C {
		t.Fatalf("0x920C(0,0) TerminateCapture MUST be sent in defer on failure; ops=%+v", camFail.ops)
	}

	// 3. MC-N10 virtual grip S1+S2 failure mid-hold MUST STILL send [0,0,0,0,0] release in defer!
	camGrip := newMockCamSession()
	_, err = RunBurst(camGrip, b, BurstOptions{
		Duration: time.Millisecond,
		Media:    "card",
		UseGrip:  true,
		AfterStartHook: func() error {
			return errors.New("injected grip failure")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "injected grip failure") {
		t.Fatalf("expected injected grip error, got %v", err)
	}
	var sawPress, sawRelease bool
	for _, op := range camGrip.ops {
		if op.code == OpSendRemoteGripState {
			if op.wpdCmd0 != propkey.CmdDataToWrite {
				t.Fatalf("0x9457 must use WPD CmdDataToWrite, got %v", op.wpdCmd0)
			}
			if bytes.Equal(op.data, []byte{GripBitS1 | GripBitS2, 0, 0, 0, 0}) {
				sawPress = true
			}
			if bytes.Equal(op.data, []byte{0, 0, 0, 0, 0}) {
				sawRelease = true
			}
		}
	}
	if !sawPress || !sawRelease {
		t.Fatalf("MC-N10 grip press=%v release=%v (both required even on failure)", sawPress, sawRelease)
	}

	// 4. Count-only burst sets 0x5018 and triggers 0x9207(-1, card) without 0x920C.
	camCnt := newMockCamSession()
	resCnt, err := RunBurst(camCnt, b, BurstOptions{Count: 5, Duration: 0, Media: "card"})
	if err != nil || !resCnt.StoppedOK || resCnt.Method != "0x9207_burst_count" {
		t.Fatalf("count-only burst unexpected: %+v err=%v", resCnt, err)
	}
	if binary.LittleEndian.Uint16(camCnt.props[PropBurstNumber]) != 5 {
		t.Fatalf("0x5018 BurstNumber not set to 5")
	}
}

func TestAFAndLiveViewControls(t *testing.T) {
	cam := newMockCamSession()
	b := &cmds.Builder{}

	if err := AfDrive(cam, b); err != nil {
		t.Fatalf("AfDrive: %v", err)
	}
	if err := AfDriveCancel(cam, b); err != nil {
		t.Fatalf("AfDriveCancel: %v", err)
	}
	if err := MfDrive(cam, b, 1, 250); err != nil {
		t.Fatalf("MfDrive near: %v", err)
	}
	if err := MfDrive(cam, b, 2, 100); err != nil {
		t.Fatalf("MfDrive far: %v", err)
	}
	if err := MfDrive(cam, b, 1, 0); err == nil {
		t.Fatal("MfDrive step=0 should fail")
	}
	if err := MfDrive(cam, b, 1, 40000); err == nil {
		t.Fatal("MfDrive step>32767 should fail")
	}
	if err := ChangeAfArea(cam, b, 400, 300); err != nil {
		t.Fatalf("ChangeAfArea: %v", err)
	}
	if err := StartSubjectTracking(cam, b, 512, 340); err != nil {
		t.Fatalf("StartSubjectTracking: %v", err)
	}
	if err := StopSubjectTracking(cam, b); err != nil {
		t.Fatalf("StopSubjectTracking: %v", err)
	}
	if err := RunVirtualGripHold(cam, b, GripBitS1, time.Millisecond, nil); err != nil {
		t.Fatalf("S1 hold: %v", err)
	}

	wantOps := []uint16{
		OpAfDrive, OpAfDriveCancel, OpMfDrive, OpMfDrive,
		OpChangeAfArea, OpStartSubjectTracking, OpStopSubjectTracking,
		OpNotifyAccessoryInfo, OpStartRemoteGripSession, OpSendRemoteGripState, OpSendRemoteGripState,
	}
	if len(cam.ops) != len(wantOps) {
		t.Fatalf("recorded %d ops, want %d: %+v", len(cam.ops), len(wantOps), cam.ops)
	}
	for i, w := range wantOps {
		if cam.ops[i].code != w {
			t.Fatalf("op[%d] = 0x%04x, want 0x%04x", i, cam.ops[i].code, w)
		}
	}
	if !bytes.Equal(cam.ops[len(cam.ops)-1].data, []byte{0, 0, 0, 0, 0}) {
		t.Fatalf("final S1 op must be zero release, got %x", cam.ops[len(cam.ops)-1].data)
	}

	// LiveView 0x9428 v2.1 header + JPEG extraction + defer 0x9202 on failure.
	lvBuf := make([]byte, 0x406)
	binary.BigEndian.PutUint16(lvBuf[0x000:0x002], 2)
	binary.BigEndian.PutUint16(lvBuf[0x002:0x004], 1)
	binary.BigEndian.PutUint32(lvBuf[0x008:0x00c], 0x400)
	binary.BigEndian.PutUint32(lvBuf[0x00c:0x010], 6)
	binary.BigEndian.PutUint16(lvBuf[0x01c:0x01e], 1024)
	binary.BigEndian.PutUint16(lvBuf[0x01e:0x020], 680)
	lvBuf[0x02c] = 1
	binary.BigEndian.PutUint16(lvBuf[0x030:0x032], 120)
	binary.BigEndian.PutUint16(lvBuf[0x032:0x034], 120)
	binary.BigEndian.PutUint16(lvBuf[0x034:0x036], 512)
	binary.BigEndian.PutUint16(lvBuf[0x036:0x038], 340)
	wantJPG := []byte{0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9}
	copy(lvBuf[0x400:], wantJPG)

	camLV := newMockCamSession()
	camLV.lvPayload = lvBuf
	lvRes, err := GrabLiveViewFrame(camLV, b, true, 0)
	if err != nil {
		t.Fatalf("GrabLiveViewFrame failed: %v", err)
	}
	if !bytes.Equal(lvRes.JPEG, wantJPG) || lvRes.Header.MajorVersion != 2 || len(lvRes.Header.Boxes) != 1 {
		t.Fatalf("LiveView decode mismatch: hdr=%+v jpg=%x", lvRes.Header, lvRes.JPEG)
	}
	if len(camLV.ops) != 3 || camLV.ops[0].code != OpStartLiveView ||
		camLV.ops[1].code != OpGetLiveViewImageEx || camLV.ops[1].wpdCmd0 != propkey.CmdDataToRead ||
		camLV.ops[2].code != OpEndLiveView {
		t.Fatalf("LiveView op sequence mismatch: %+v", camLV.ops)
	}

	// Failure during 0x9428 MUST still invoke 0x9202 EndLiveView in defer!
	camLVFail := newMockCamSession()
	camLVFail.failOp = OpGetLiveViewImageEx
	if _, err := GrabLiveViewFrame(camLVFail, b, true, 0); err == nil {
		t.Fatal("expected 0x9428 failure")
	}
	if len(camLVFail.ops) != 3 || camLVFail.ops[2].code != OpEndLiveView {
		t.Fatalf("expected 0x9202 EndLiveView in defer on 0x9428 failure, got %+v", camLVFail.ops)
	}
}
