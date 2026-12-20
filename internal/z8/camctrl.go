// SPDX-License-Identifier: Apache-2.0
// Live Nikon Z8 (v3.12 / stock retail sec2) USB PTP camera control suite:
// exposure, white balance, metering, drive/burst (CL/CH/C15..C120), AF/MF,
// subject detection, 5-axis IBIS/VR, single & timed continuous burst capture,
// MC-N10 virtual grip S1/S2 hold with guaranteed defer release, SDRAM drain,
// and 0x9428 LiveView capture. Zero NOR writes; explicit WPD & USB envelopes.
package z8

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// Verified Z8 v3.12 PTP DeviceProperty codes (16-bit via 0x1015/0x1016,
// 32-bit 0x0001D0xx via 0x943B/0x943C).
const (
	PropCompressionSetting   uint32 = 0x00005004 // UINT8  RW: 0..5=JPEG Basic..Fine*, 7=RAW, 8..13=RAW+JPEG Basic..Fine*
	PropWhiteBalance         uint32 = 0x00005005 // UINT16 RW: 2=Auto, 4=Sunny, 5=Fluor, 6=Incan, 7=Flash, 0x8010=Cloudy, 0x8011=Shade, 0x8012=K, 0x8013=Preset, 0x8016=Natural
	PropFNumber              uint32 = 0x00005007 // UINT16 RW: f * 100 (e.g. 280 = f/2.8)
	PropFocusMode            uint32 = 0x0000500A // UINT16 RO: 1=MF, 0x8010=AF-S, 0x8011=AF-C, 0x8013=AF-F
	PropExposureMeteringMode uint32 = 0x0000500B // UINT16 RW: 2=CW, 3=Matrix, 4=Spot, 0x8010=Highlight
	PropExposureProgramMode  uint32 = 0x0000500E // UINT16 RW: 1=M, 2=P, 3=A, 4=S
	PropExposureIndex        uint32 = 0x0000500F // UINT16 RW: ISO 32..51200
	PropExposureBiasComp     uint32 = 0x00005010 // INT16  RW: millistops -5000..+5000
	PropStillCaptureMode     uint32 = 0x00005013 // UINT16 RW: 1=S, 2=CH, 0x8010=CL, 0x8011=Timer, 0x810F=C15, 0x811E=C30, 0x813C=C60, 0x8178=C120
	PropBurstNumber          uint32 = 0x00005018 // UINT16 RW: 1..65535
	PropRawCompression       uint32 = 0x0000D016 // UINT8  RW: 0=Lossless, 3=HE*, 4=HE
	PropWbColorTemp          uint32 = 0x0000D01E // UINT16 RW: 2500..10000 step 10
	PropStillAfAreaMode      uint32 = 0x0000D05D // UINT16 RW: Pinpoint/Single/Dyn/Wide/3D/Auto
	PropStillAfModeSelect    uint32 = 0x0000D061 // UINT8  RW: 0=AF-S, 1=AF-C, 4=MF
	PropCLSpeedFps           uint32 = 0x0000D068 // UINT8  RW: 1,2,3,4,5,6,8,10
	PropNikonShutterSpeed    uint32 = 0x0000D100 // UINT32 RW: (num<<16)|den; 0xFFFFFFFF=Bulb, 0xFFFFFFFD=Time
	PropLensOpticalVRSwitch  uint32 = 0x0000D10C // UINT8  RO: 1=On, 2=Off
	PropSynchroVRStatus      uint32 = 0x0000D12E // UINT8  RO: 0=Off/NA, 2=Normal, 3=Sport
	PropStillVR              uint32 = 0x0000D138 // UINT8  RW: 0=Off, 1=Normal, 2=Sport
	PropCHSpeedFps           uint32 = 0x0000D186 // UINT8  RW: 10,12,15,20
	PropMovVR                uint32 = 0x0000D1F9 // UINT8  RW: 0=Off, 1=Normal, 2=Sport, 100=Same
	PropMovElectronicVR      uint32 = 0x0000D314 // UINT8  RW: 0=Off, 1=On
	PropStillAfSubjectDetect uint32 = 0x0001D005 // UINT8  RW (0x943B/0x943C): 0..6
	PropLensCurrentFocusPos  uint32 = 0x0001D073 // UINT32 RO (0x943B)
)

// Verified Z8 v3.12 shooting / AF / LiveView / MC-N10 PTP opcodes.
const (
	OpAfDrive                 uint16 = 0x90C1
	OpChangeCameraMode        uint16 = 0x90C2
	OpDeleteImagesInSdram     uint16 = 0x90C3
	OpDeviceReady             uint16 = 0x90C8
	OpStartLiveView           uint16 = 0x9201
	OpEndLiveView             uint16 = 0x9202
	OpMfDrive                 uint16 = 0x9204
	OpChangeAfArea            uint16 = 0x9205
	OpAfDriveCancel           uint16 = 0x9206
	OpInitiateCaptureRecMedia uint16 = 0x9207
	OpTerminateCapture        uint16 = 0x920C
	OpGetEventEx              uint16 = 0x941C
	OpStartSubjectTracking    uint16 = 0x9424
	OpStopSubjectTracking     uint16 = 0x9425
	OpGetLiveViewImageEx      uint16 = 0x9428
	OpGetDevicePropValueEx    uint16 = 0x943B
	OpSetDevicePropValueEx    uint16 = 0x943C
	OpNotifyAccessoryInfo     uint16 = 0x9455
	OpStartRemoteGripSession  uint16 = 0x9456
	OpSendRemoteGripState     uint16 = 0x9457
)

// MC-N10 virtual grip button bits (buf[0] of 5-byte 0x9457 payload).
const (
	GripBitS1  byte = 0x01
	GripBitS2  byte = 0x02
	GripBitRec byte = 0x20
)

func ptpWriteCmd(b *cmds.Builder, op uint16, payload []byte, params ...uint32) cmds.Command {
	c := b.Raw(op, params, payload)
	c.Danger = false
	c.Msg = propkey.DataToWrite(op, payload, params...)
	return c
}

// GetDeviceProp reads a 16-bit (0x1015) or 32-bit (0x943B) Z8 DeviceProperty.
func GetDeviceProp(sess transport.Session, b *cmds.Builder, code uint32) ([]byte, error) {
	op := ptp.OCGetDevicePropValue
	if code > 0xFFFF {
		op = OpGetDevicePropValueEx
	}
	res, err := sess.Exec(ptpReadCmd(b, op, code))
	if err != nil {
		return nil, fmt.Errorf("get prop 0x%08x (op 0x%04x): %w", code, op, err)
	}
	if !res.OK {
		return nil, fmt.Errorf("get prop 0x%08x (op 0x%04x) rejected: %s", code, op, res.String())
	}
	return res.Data, nil
}

// SetDeviceProp writes a 16-bit (0x1016) or 32-bit (0x943C) Z8 DeviceProperty.
func SetDeviceProp(sess transport.Session, b *cmds.Builder, code uint32, payload []byte) error {
	op := ptp.OCSetDevicePropValue
	if code > 0xFFFF {
		op = OpSetDevicePropValueEx
	}
	res, err := sess.Exec(ptpWriteCmd(b, op, payload, code))
	if err != nil {
		return fmt.Errorf("set prop 0x%08x (op 0x%04x): %w", code, op, err)
	}
	if !res.OK {
		return fmt.Errorf("set prop 0x%08x (op 0x%04x) rejected: %s", code, op, res.String())
	}
	return nil
}

func SetDevicePropU8(sess transport.Session, b *cmds.Builder, code uint32, v uint8) error {
	return SetDeviceProp(sess, b, code, []byte{v})
}

func SetDevicePropU16(sess transport.Session, b *cmds.Builder, code uint32, v uint16) error {
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], v)
	return SetDeviceProp(sess, b, code, buf[:])
}

func SetDevicePropI16(sess transport.Session, b *cmds.Builder, code uint32, v int16) error {
	return SetDevicePropU16(sess, b, code, uint16(v))
}

func SetDevicePropU32(sess transport.Session, b *cmds.Builder, code uint32, v uint32) error {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], v)
	return SetDeviceProp(sess, b, code, buf[:])
}

// SetHostMode toggles 0x90C2 ChangeCameraMode (1=Host Tether, 0=Camera).
func SetHostMode(sess transport.Session, b *cmds.Builder, enable bool) error {
	p1 := uint32(0)
	if enable {
		p1 = 1
	}
	res, err := sess.Exec(ptpNoDataCmd(b, OpChangeCameraMode, p1))
	if err != nil {
		return fmt.Errorf("0x90C2(%d): %w", p1, err)
	}
	if !res.OK {
		return fmt.Errorf("0x90C2(%d) rejected: %s", p1, res.String())
	}
	return nil
}

// ---------------- Human <-> Wire Enum & Value Encoders ----------------

func ParseExposureMode(s string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "M", "MANUAL":
		return 1, nil
	case "P", "PROGRAM":
		return 2, nil
	case "A", "APERTURE":
		return 3, nil
	case "S", "SHUTTER":
		return 4, nil
	default:
		return 0, fmt.Errorf("invalid exposure mode %q (want M|P|A|S)", s)
	}
}

func FormatExposureMode(v uint16) string {
	switch v {
	case 1:
		return "M"
	case 2:
		return "P"
	case 3:
		return "A"
	case 4:
		return "S"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// ParseShutterSpeed encodes "1/250", "0.5", "1.3", "2", "bulb", "time" into
// Z8 0xD100 NikonShutterSpeed UINT32 ((num<<16)|den).
func ParseShutterSpeed(s string) (uint32, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	t = strings.TrimSuffix(t, "s")
	switch t {
	case "bulb", "b":
		return 0xFFFFFFFF, nil
	case "time", "t":
		return 0xFFFFFFFD, nil
	}
	if strings.Contains(t, "/") {
		parts := strings.SplitN(t, "/", 2)
		num, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
		den, err2 := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
		if err1 != nil || err2 != nil || num == 0 || den == 0 {
			return 0, fmt.Errorf("invalid shutter fraction %q", s)
		}
		return (uint32(num) << 16) | uint32(den), nil
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("invalid shutter speed %q (want e.g. 1/250, 0.5, 2, bulb, time)", s)
	}
	if f >= 1.0 {
		if math.Abs(f-math.Round(f)) < 1e-6 {
			sec := uint32(math.Round(f))
			if sec > 0xFFFF {
				return 0, fmt.Errorf("shutter %q exceeds uint16 seconds", s)
			}
			return (sec << 16) | 1, nil
		}
		num10 := uint32(math.Round(f * 10.0))
		if num10 == 0 || num10 > 0xFFFF {
			return 0, fmt.Errorf("shutter %q out of range", s)
		}
		return (num10 << 16) | 10, nil
	}
	// Sub-second decimal: prefer 1/N when exact (e.g. 0.5 -> 1/2, 0.25 -> 1/4),
	// otherwise use Z8's 10/D encoding (e.g. 0.4 -> 10/25, 0.6 -> 10/16).
	inv := 1.0 / f
	if math.Abs(inv-math.Round(inv)) < 1e-3 && math.Round(inv) <= 32000 {
		return (1 << 16) | uint32(math.Round(inv)), nil
	}
	den10 := uint32(math.Round(10.0 / f))
	if den10 == 0 || den10 > 0xFFFF {
		return 0, fmt.Errorf("shutter %q out of range", s)
	}
	return (10 << 16) | den10, nil
}

func FormatShutterSpeed(v uint32) string {
	switch v {
	case 0xFFFFFFFF:
		return "Bulb"
	case 0xFFFFFFFD:
		return "Time"
	}
	num := v >> 16
	den := v & 0xFFFF
	if den == 0 {
		return fmt.Sprintf("0x%08x", v)
	}
	if den == 1 {
		return fmt.Sprintf("%ds", num)
	}
	if num == 1 {
		return fmt.Sprintf("1/%d", den)
	}
	return fmt.Sprintf("%.2fs (%d/%d)", float64(num)/float64(den), num, den)
}

func ParseAperture(s string) (uint16, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	t = strings.TrimPrefix(t, "f/")
	t = strings.TrimPrefix(t, "f")
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0.7 || f > 64.0 {
		return 0, fmt.Errorf("invalid aperture %q (want e.g. 2.8)", s)
	}
	return uint16(math.Round(f * 100.0)), nil
}

func FormatAperture(v uint16) string {
	return fmt.Sprintf("f/%.1f", float64(v)/100.0)
}

// ParseExpCompEV converts EV stops (e.g. "-1.0", "+0.3", "0.7", "-0.5") to Z8
// 0x5010 INT16 millistops (-5000..+5000), snapping 1/3-stop inputs (.3/.33 -> 333, .7/.67 -> 666).
func ParseExpCompEV(s string) (int16, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || f < -5.0 || f > 5.0 || math.IsNaN(f) {
		return 0, fmt.Errorf("invalid EV compensation %q (want -5.0..+5.0)", s)
	}
	sign := 1.0
	if f < 0 {
		sign = -1.0
		f = -f
	}
	whole := math.Floor(f + 1e-9)
	frac := f - whole
	var fracMs int
	switch {
	case frac < 0.08:
		fracMs = 0
	case math.Abs(frac-1.0/3.0) < 0.06 || math.Abs(frac-0.3) < 0.06:
		fracMs = 333
	case math.Abs(frac-0.5) < 0.06:
		fracMs = 500
	case math.Abs(frac-2.0/3.0) < 0.06 || math.Abs(frac-0.7) < 0.06:
		fracMs = 666
	default:
		fracMs = int(math.Round(frac * 1000.0))
	}
	total := int(sign) * (int(whole)*1000 + fracMs)
	if total < -5000 || total > 5000 {
		return 0, fmt.Errorf("EV compensation %q out of [-5000..+5000] millistops", s)
	}
	return int16(total), nil
}

func FormatExpCompEV(v int16) string {
	return fmt.Sprintf("%+.2f EV (%d)", float64(v)/1000.0, v)
}

func ParseWhiteBalance(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "auto":
		return 0x0002, nil
	case "sunny", "daylight":
		return 0x0004, nil
	case "fluor", "fluorescent":
		return 0x0005, nil
	case "incan", "incandescent", "tungsten":
		return 0x0006, nil
	case "flash":
		return 0x0007, nil
	case "cloudy":
		return 0x8010, nil
	case "shade":
		return 0x8011, nil
	case "kelvin", "k", "colortemp":
		return 0x8012, nil
	case "preset", "pre":
		return 0x8013, nil
	case "natural", "natural-auto":
		return 0x8016, nil
	default:
		return 0, fmt.Errorf("invalid white balance %q (want auto|sunny|cloudy|shade|fluor|incan|flash|natural|kelvin|preset)", s)
	}
}

func FormatWhiteBalance(v uint16) string {
	switch v {
	case 0x0002:
		return "Auto"
	case 0x0004:
		return "Sunny"
	case 0x0005:
		return "Fluorescent"
	case 0x0006:
		return "Incandescent"
	case 0x0007:
		return "Flash"
	case 0x8010:
		return "Cloudy"
	case 0x8011:
		return "Shade"
	case 0x8012:
		return "Kelvin"
	case 0x8013:
		return "Preset"
	case 0x8016:
		return "NaturalAuto"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ParseMetering(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "cw", "center", "center-weighted":
		return 0x0002, nil
	case "matrix", "multi":
		return 0x0003, nil
	case "spot":
		return 0x0004, nil
	case "highlight", "highlight-weighted":
		return 0x8010, nil
	default:
		return 0, fmt.Errorf("invalid metering %q (want matrix|cw|spot|highlight)", s)
	}
}

func FormatMetering(v uint16) string {
	switch v {
	case 0x0002:
		return "CenterWeighted"
	case 0x0003:
		return "Matrix"
	case 0x0004:
		return "Spot"
	case 0x8010:
		return "HighlightWeighted"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ParseReleaseMode(s string) (uint16, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "S", "SINGLE":
		return 0x0001, nil
	case "CH":
		return 0x0002, nil
	case "CL":
		return 0x8010, nil
	case "TIMER", "SELF-TIMER":
		return 0x8011, nil
	case "C15":
		return 0x810F, nil
	case "C30":
		return 0x811E, nil
	case "C60":
		return 0x813C, nil
	case "C120":
		return 0x8178, nil
	default:
		return 0, fmt.Errorf("invalid drive/release mode %q (want S|CL|CH|C15|C30|C60|C120|timer)", s)
	}
}

func FormatReleaseMode(v uint16) string {
	switch v {
	case 0x0001:
		return "S"
	case 0x0002:
		return "CH"
	case 0x8010:
		return "CL"
	case 0x8011:
		return "SelfTimer"
	case 0x810F:
		return "C15"
	case 0x811E:
		return "C30"
	case 0x813C:
		return "C60"
	case 0x8178:
		return "C120"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ParseCompressionSetting(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "jpeg-basic":
		return 0, nil
	case "jpeg-basic*", "jpeg-basic-star":
		return 1, nil
	case "jpeg-normal":
		return 2, nil
	case "jpeg-normal*", "jpeg-normal-star":
		return 3, nil
	case "jpeg", "jpeg-fine":
		return 4, nil
	case "jpeg-fine*", "jpeg-fine-star":
		return 5, nil
	case "raw", "nef":
		return 7, nil
	case "raw+jpeg-basic":
		return 8, nil
	case "raw+jpeg-basic*":
		return 9, nil
	case "raw+jpeg-normal":
		return 10, nil
	case "raw+jpeg-normal*":
		return 11, nil
	case "raw+jpeg", "raw+jpeg-fine":
		return 12, nil
	case "raw+jpeg-fine*":
		return 13, nil
	default:
		v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 8)
		if err == nil && v <= 13 {
			return uint8(v), nil
		}
		return 0, fmt.Errorf("invalid quality %q (want jpeg|raw|raw+jpeg)", s)
	}
}

func FormatCompressionSetting(v uint8) string {
	switch v {
	case 0:
		return "JPEG-Basic"
	case 1:
		return "JPEG-Basic*"
	case 2:
		return "JPEG-Normal"
	case 3:
		return "JPEG-Normal*"
	case 4:
		return "JPEG-Fine"
	case 5:
		return "JPEG-Fine*"
	case 7:
		return "RAW"
	case 8:
		return "RAW+JPEG-Basic"
	case 9:
		return "RAW+JPEG-Basic*"
	case 10:
		return "RAW+JPEG-Normal"
	case 11:
		return "RAW+JPEG-Normal*"
	case 12:
		return "RAW+JPEG-Fine"
	case 13:
		return "RAW+JPEG-Fine*"
	default:
		return fmt.Sprintf("Compression(%d)", v)
	}
}

func ParseRawCompression(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "lossless":
		return 0, nil
	case "he-star", "he*", "high-efficiency-star":
		return 3, nil
	case "he", "high-efficiency":
		return 4, nil
	default:
		return 0, fmt.Errorf("invalid raw-comp %q (want lossless|he-star|he)", s)
	}
}

func FormatRawCompression(v uint8) string {
	switch v {
	case 0:
		return "Lossless"
	case 3:
		return "HE*"
	case 4:
		return "HE"
	default:
		return fmt.Sprintf("RawComp(%d)", v)
	}
}

func ParseAfModeSelect(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "af-s", "afs":
		return 0, nil
	case "af-c", "afc":
		return 1, nil
	case "mf":
		return 4, nil
	default:
		return 0, fmt.Errorf("invalid af-mode %q (want af-s|af-c|mf)", s)
	}
}

func FormatAfModeSelect(v uint8) string {
	switch v {
	case 0:
		return "AF-S"
	case 1:
		return "AF-C"
	case 4:
		return "MF"
	default:
		return fmt.Sprintf("AfMode(%d)", v)
	}
}

func FormatFocusModeRO(v uint16) string {
	switch v {
	case 0x0001:
		return "MF"
	case 0x8010:
		return "AF-S"
	case 0x8011:
		return "AF-C"
	case 0x8013:
		return "AF-F"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ParseAfAreaMode(s string) (uint16, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pinpoint":
		return 0x8017, nil
	case "single":
		return 0x8010, nil
	case "dyn-s":
		return 0x8013, nil
	case "dyn-m":
		return 0x0002, nil
	case "dyn-l":
		return 0x8014, nil
	case "wide-s":
		return 0x8018, nil
	case "wide-l":
		return 0x8019, nil
	case "wide-c1":
		return 0x801E, nil
	case "wide-c2":
		return 0x801F, nil
	case "3d", "3d-tracking":
		return 0x8012, nil
	case "auto", "auto-area":
		return 0x8011, nil
	default:
		return 0, fmt.Errorf("invalid af-area %q (want pinpoint|single|dyn-s|dyn-m|dyn-l|wide-s|wide-l|wide-c1|wide-c2|3d|auto)", s)
	}
}

func FormatAfAreaMode(v uint16) string {
	switch v {
	case 0x8017:
		return "Pinpoint"
	case 0x8010:
		return "Single"
	case 0x8013:
		return "Dynamic-S"
	case 0x0002:
		return "Dynamic-M"
	case 0x8014:
		return "Dynamic-L"
	case 0x8018:
		return "Wide-S"
	case 0x8019:
		return "Wide-L"
	case 0x801E:
		return "Wide-C1"
	case 0x801F:
		return "Wide-C2"
	case 0x8012:
		return "3D-Tracking"
	case 0x8011:
		return "Auto-Area"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func ParseSubjectDetection(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off":
		return 0, nil
	case "auto":
		return 1, nil
	case "people":
		return 2, nil
	case "animal":
		return 3, nil
	case "vehicle":
		return 4, nil
	case "birds":
		return 5, nil
	case "airplanes":
		return 6, nil
	default:
		return 0, fmt.Errorf("invalid subject detection %q (want off|auto|people|animal|vehicle|birds|airplanes)", s)
	}
}

func ParseStillVR(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off":
		return 0, nil
	case "normal", "on":
		return 1, nil
	case "sport":
		return 2, nil
	default:
		return 0, fmt.Errorf("invalid VR mode %q (want off|normal|sport)", s)
	}
}

func FormatStillVR(v uint8) string {
	switch v {
	case 0:
		return "Off"
	case 1:
		return "Normal"
	case 2:
		return "Sport"
	default:
		return fmt.Sprintf("VR(%d)", v)
	}
}

func ParseMovVR(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off":
		return 0, nil
	case "normal", "on":
		return 1, nil
	case "sport":
		return 2, nil
	case "same":
		return 100, nil
	default:
		return 0, fmt.Errorf("invalid mov-vr %q (want off|normal|sport|same)", s)
	}
}

func FormatMovVR(v uint8) string {
	switch v {
	case 0:
		return "Off"
	case 1:
		return "Normal"
	case 2:
		return "Sport"
	case 100:
		return "SameAsPhoto"
	default:
		return fmt.Sprintf("MovVR(%d)", v)
	}
}

func ParseMovElectronicVR(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off", "0", "false":
		return 0, nil
	case "on", "1", "true":
		return 1, nil
	default:
		return 0, fmt.Errorf("invalid mov-evr %q (want off|on)", s)
	}
}

func FormatLensVRSwitch(v uint8) string {
	switch v {
	case 1:
		return "On"
	case 2:
		return "Off"
	default:
		return fmt.Sprintf("LensVR(%d)", v)
	}
}

func FormatSynchroVR(v uint8) string {
	switch v {
	case 0:
		return "Off/NA"
	case 2:
		return "NormalSynchro"
	case 3:
		return "SportSynchro"
	default:
		return fmt.Sprintf("SynchroVR(%d)", v)
	}
}

// ---------------- 1. Camera Status ----------------

// CameraStatus holds live decoded Z8 v3.12 shooting, AF, and VR properties.
type CameraStatus struct {
	CapturedAt      string            `json:"captured_at"`
	HostModeEnabled bool              `json:"host_mode_enabled,omitempty"`
	ExposureModeRaw uint16            `json:"exposure_mode_raw"`
	ExposureMode    string            `json:"exposure_mode"`
	ISO             uint16            `json:"iso"`
	ShutterRaw      uint32            `json:"shutter_raw"`
	Shutter         string            `json:"shutter"`
	FNumberRaw      uint16            `json:"f_number_raw"`
	Aperture        string            `json:"aperture"`
	ExpCompRaw      int16             `json:"exp_comp_millistops"`
	ExpComp         string            `json:"exp_comp"`
	WBRaw           uint16            `json:"wb_raw"`
	WB              string            `json:"wb"`
	MeteringRaw     uint16            `json:"metering_raw"`
	Metering        string            `json:"metering"`
	ReleaseModeRaw  uint16            `json:"release_mode_raw"`
	ReleaseMode     string            `json:"release_mode"`
	CLFps           uint8             `json:"cl_fps"`
	CHFps           uint8             `json:"ch_fps"`
	BurstNumber     uint16            `json:"burst_number"`
	CompressionRaw  uint8             `json:"compression_raw"`
	Compression     string            `json:"compression"`
	RawCompRaw      uint8             `json:"raw_compression_raw"`
	RawComp         string            `json:"raw_compression"`
	FocusModeRaw    uint16            `json:"focus_mode_raw"`
	FocusMode       string            `json:"focus_mode"`
	StillAfModeRaw  uint8             `json:"still_af_mode_raw"`
	StillAfMode     string            `json:"still_af_mode"`
	AfAreaRaw       uint16            `json:"af_area_raw"`
	AfArea          string            `json:"af_area"`
	SubjectRaw      uint8             `json:"subject_detect_raw"`
	Subject         string            `json:"subject_detect"`
	StillVRRaw      uint8             `json:"still_vr_raw"`
	StillVR         string            `json:"still_vr"`
	MovVRRaw        uint8             `json:"mov_vr_raw"`
	MovVR           string            `json:"mov_vr"`
	MovEVRRaw       uint8             `json:"mov_evr_raw"`
	MovEVR          string            `json:"mov_evr"`
	LensVRRaw       uint8             `json:"lens_vr_raw"`
	LensVR          string            `json:"lens_vr"`
	SynchroVRRaw    uint8             `json:"synchro_vr_raw"`
	SynchroVR       string            `json:"synchro_vr"`
	FocusPosition   uint32            `json:"focus_position"`
	ReadErrors      map[string]string `json:"read_errors,omitempty"`
}

// ReadCameraStatus reads all live Z8 shooting/AF/VR DeviceProps cleanly.
// Individual unavailable/context-gated properties are recorded in ReadErrors
// instead of aborting the whole status read.
func ReadCameraStatus(sess transport.Session, b *cmds.Builder, enableHostMode bool) (*CameraStatus, error) {
	if enableHostMode {
		if err := SetHostMode(sess, b, true); err != nil {
			return nil, err
		}
	}
	st := &CameraStatus{
		CapturedAt:      time.Now().UTC().Format(time.RFC3339),
		HostModeEnabled: enableHostMode,
		ReadErrors:      map[string]string{},
	}

	readU8 := func(name string, code uint32, dst *uint8) {
		raw, err := GetDeviceProp(sess, b, code)
		if err != nil {
			st.ReadErrors[name] = err.Error()
			return
		}
		if len(raw) < 1 {
			st.ReadErrors[name] = "short 0B payload"
			return
		}
		*dst = raw[0]
	}
	readU16 := func(name string, code uint32, dst *uint16) {
		raw, err := GetDeviceProp(sess, b, code)
		if err != nil {
			st.ReadErrors[name] = err.Error()
			return
		}
		if len(raw) < 2 {
			st.ReadErrors[name] = fmt.Sprintf("short %dB payload", len(raw))
			return
		}
		*dst = binary.LittleEndian.Uint16(raw[0:2])
	}
	readU32 := func(name string, code uint32, dst *uint32) {
		raw, err := GetDeviceProp(sess, b, code)
		if err != nil {
			st.ReadErrors[name] = err.Error()
			return
		}
		if len(raw) < 4 {
			st.ReadErrors[name] = fmt.Sprintf("short %dB payload", len(raw))
			return
		}
		*dst = binary.LittleEndian.Uint32(raw[0:4])
	}

	readU16("exposure_mode", PropExposureProgramMode, &st.ExposureModeRaw)
	st.ExposureMode = FormatExposureMode(st.ExposureModeRaw)

	readU16("iso", PropExposureIndex, &st.ISO)

	readU32("shutter", PropNikonShutterSpeed, &st.ShutterRaw)
	st.Shutter = FormatShutterSpeed(st.ShutterRaw)

	readU16("aperture", PropFNumber, &st.FNumberRaw)
	st.Aperture = FormatAperture(st.FNumberRaw)

	var expCompU16 uint16
	readU16("exp_comp", PropExposureBiasComp, &expCompU16)
	st.ExpCompRaw = int16(expCompU16)
	st.ExpComp = FormatExpCompEV(st.ExpCompRaw)

	readU16("wb", PropWhiteBalance, &st.WBRaw)
	st.WB = FormatWhiteBalance(st.WBRaw)

	readU16("metering", PropExposureMeteringMode, &st.MeteringRaw)
	st.Metering = FormatMetering(st.MeteringRaw)

	readU16("release_mode", PropStillCaptureMode, &st.ReleaseModeRaw)
	st.ReleaseMode = FormatReleaseMode(st.ReleaseModeRaw)

	readU8("cl_fps", PropCLSpeedFps, &st.CLFps)
	readU8("ch_fps", PropCHSpeedFps, &st.CHFps)
	readU16("burst_number", PropBurstNumber, &st.BurstNumber)

	readU8("compression", PropCompressionSetting, &st.CompressionRaw)
	st.Compression = FormatCompressionSetting(st.CompressionRaw)

	readU8("raw_compression", PropRawCompression, &st.RawCompRaw)
	st.RawComp = FormatRawCompression(st.RawCompRaw)

	readU16("focus_mode", PropFocusMode, &st.FocusModeRaw)
	st.FocusMode = FormatFocusModeRO(st.FocusModeRaw)

	readU8("still_af_mode", PropStillAfModeSelect, &st.StillAfModeRaw)
	st.StillAfMode = FormatAfModeSelect(st.StillAfModeRaw)

	readU16("af_area", PropStillAfAreaMode, &st.AfAreaRaw)
	st.AfArea = FormatAfAreaMode(st.AfAreaRaw)

	readU8("subject_detect", PropStillAfSubjectDetect, &st.SubjectRaw)
	st.Subject = SubjectDetectionName(st.SubjectRaw)

	readU8("still_vr", PropStillVR, &st.StillVRRaw)
	st.StillVR = FormatStillVR(st.StillVRRaw)

	readU8("mov_vr", PropMovVR, &st.MovVRRaw)
	st.MovVR = FormatMovVR(st.MovVRRaw)

	readU8("mov_evr", PropMovElectronicVR, &st.MovEVRRaw)
	if st.MovEVRRaw != 0 {
		st.MovEVR = "On"
	} else {
		st.MovEVR = "Off"
	}

	readU8("lens_vr", PropLensOpticalVRSwitch, &st.LensVRRaw)
	st.LensVR = FormatLensVRSwitch(st.LensVRRaw)

	readU8("synchro_vr", PropSynchroVRStatus, &st.SynchroVRRaw)
	st.SynchroVR = FormatSynchroVR(st.SynchroVRRaw)

	readU32("focus_position", PropLensCurrentFocusPos, &st.FocusPosition)

	if len(st.ReadErrors) == 0 {
		st.ReadErrors = nil
	}
	return st, nil
}

// ---------------- 2. Camera Property Setter ----------------

// CameraSettings specifies any subset of Z8 properties to update in one batch.
type CameraSettings struct {
	HostMode     bool
	ExposureMode *uint16 // 0x500E
	ISO          *uint16 // 0x500F
	Shutter      *uint32 // 0xD100
	Aperture     *uint16 // 0x5007
	ExpComp      *int16  // 0x5010
	WB           *uint16 // 0x5005
	Kelvin       *uint16 // 0xD01E (2500..10000 step 10)
	Metering     *uint16 // 0x500B
	ReleaseMode  *uint16 // 0x5013
	CLFps        *uint8  // 0xD068
	CHFps        *uint8  // 0xD186
	BurstNumber  *uint16 // 0x5018
	Compression  *uint8  // 0x5004
	RawComp      *uint8  // 0xD016
	AfMode       *uint8  // 0xD061
	AfArea       *uint16 // 0xD05D
	Subject      *uint8  // 0x0001D005 (via 0x943C)
	StillVR      *uint8  // 0xD138
	MovVR        *uint8  // 0xD1F9
	MovEVR       *uint8  // 0xD314
}

// AppliedSetting records one successfully written property.
type AppliedSetting struct {
	Name    string `json:"name"`
	CodeHex string `json:"code_hex"`
	Opcode  string `json:"opcode"`
	Value   string `json:"value"`
}

// ApplyCameraSettings writes every non-nil field of CameraSettings in safe order
// (exposure mode before ISO/shutter/aperture; WB=Kelvin before 0xD01E color temp;
// 16-bit props via 0x1016, 32-bit 0x0001D0xx props via 0x943C).
func ApplyCameraSettings(sess transport.Session, b *cmds.Builder, cfg CameraSettings) ([]AppliedSetting, error) {
	if cfg.HostMode {
		if err := SetHostMode(sess, b, true); err != nil {
			return nil, err
		}
	}
	var applied []AppliedSetting
	record := func(name string, code uint32, val string) {
		op := "0x1016"
		if code > 0xFFFF {
			op = "0x943C"
		}
		applied = append(applied, AppliedSetting{
			Name: name, CodeHex: fmt.Sprintf("0x%08x", code), Opcode: op, Value: val,
		})
	}

	if cfg.ExposureMode != nil {
		if err := SetDevicePropU16(sess, b, PropExposureProgramMode, *cfg.ExposureMode); err != nil {
			return applied, err
		}
		record("mode", PropExposureProgramMode, FormatExposureMode(*cfg.ExposureMode))
	}
	if cfg.ISO != nil {
		if err := SetDevicePropU16(sess, b, PropExposureIndex, *cfg.ISO); err != nil {
			return applied, err
		}
		record("iso", PropExposureIndex, fmt.Sprintf("%d", *cfg.ISO))
	}
	if cfg.Shutter != nil {
		if err := SetDevicePropU32(sess, b, PropNikonShutterSpeed, *cfg.Shutter); err != nil {
			return applied, err
		}
		record("shutter", PropNikonShutterSpeed, FormatShutterSpeed(*cfg.Shutter))
	}
	if cfg.Aperture != nil {
		if err := SetDevicePropU16(sess, b, PropFNumber, *cfg.Aperture); err != nil {
			return applied, err
		}
		record("aperture", PropFNumber, FormatAperture(*cfg.Aperture))
	}
	if cfg.ExpComp != nil {
		if err := SetDevicePropI16(sess, b, PropExposureBiasComp, *cfg.ExpComp); err != nil {
			return applied, err
		}
		record("ev", PropExposureBiasComp, FormatExpCompEV(*cfg.ExpComp))
	}
	if cfg.WB != nil {
		if err := SetDevicePropU16(sess, b, PropWhiteBalance, *cfg.WB); err != nil {
			return applied, err
		}
		record("wb", PropWhiteBalance, FormatWhiteBalance(*cfg.WB))
	} else if cfg.Kelvin != nil {
		// Automatically switch WB mode to ColorTemp (0x8012) when --kelvin is specified alone.
		if err := SetDevicePropU16(sess, b, PropWhiteBalance, 0x8012); err != nil {
			return applied, err
		}
		record("wb", PropWhiteBalance, "Kelvin")
	}
	if cfg.Kelvin != nil {
		if *cfg.Kelvin < 2500 || *cfg.Kelvin > 10000 {
			return applied, fmt.Errorf("kelvin %d out of Z8 range 2500..10000", *cfg.Kelvin)
		}
		if err := SetDevicePropU16(sess, b, PropWbColorTemp, *cfg.Kelvin); err != nil {
			return applied, err
		}
		record("kelvin", PropWbColorTemp, fmt.Sprintf("%dK", *cfg.Kelvin))
	}
	if cfg.Metering != nil {
		if err := SetDevicePropU16(sess, b, PropExposureMeteringMode, *cfg.Metering); err != nil {
			return applied, err
		}
		record("metering", PropExposureMeteringMode, FormatMetering(*cfg.Metering))
	}
	if cfg.ReleaseMode != nil {
		if err := SetDevicePropU16(sess, b, PropStillCaptureMode, *cfg.ReleaseMode); err != nil {
			return applied, err
		}
		record("drive", PropStillCaptureMode, FormatReleaseMode(*cfg.ReleaseMode))
	}
	if cfg.CLFps != nil {
		switch *cfg.CLFps {
		case 1, 2, 3, 4, 5, 6, 8, 10:
		default:
			return applied, fmt.Errorf("invalid cl-fps %d (valid Z8 CL values: 1,2,3,4,5,6,8,10)", *cfg.CLFps)
		}
		if err := SetDevicePropU8(sess, b, PropCLSpeedFps, *cfg.CLFps); err != nil {
			return applied, err
		}
		record("cl-fps", PropCLSpeedFps, fmt.Sprintf("%d", *cfg.CLFps))
	}
	if cfg.CHFps != nil {
		switch *cfg.CHFps {
		case 10, 12, 15, 20:
		default:
			return applied, fmt.Errorf("invalid ch-fps %d (valid Z8 CH values: 10,12,15,20)", *cfg.CHFps)
		}
		if err := SetDevicePropU8(sess, b, PropCHSpeedFps, *cfg.CHFps); err != nil {
			return applied, err
		}
		record("ch-fps", PropCHSpeedFps, fmt.Sprintf("%d", *cfg.CHFps))
	}
	if cfg.BurstNumber != nil {
		if *cfg.BurstNumber == 0 {
			return applied, fmt.Errorf("burst-count must be >= 1")
		}
		if err := SetDevicePropU16(sess, b, PropBurstNumber, *cfg.BurstNumber); err != nil {
			return applied, err
		}
		record("burst-count", PropBurstNumber, fmt.Sprintf("%d", *cfg.BurstNumber))
	}
	if cfg.Compression != nil {
		if err := SetDevicePropU8(sess, b, PropCompressionSetting, *cfg.Compression); err != nil {
			return applied, err
		}
		record("quality", PropCompressionSetting, FormatCompressionSetting(*cfg.Compression))
	}
	if cfg.RawComp != nil {
		if err := SetDevicePropU8(sess, b, PropRawCompression, *cfg.RawComp); err != nil {
			return applied, err
		}
		record("raw-comp", PropRawCompression, FormatRawCompression(*cfg.RawComp))
	}
	if cfg.AfMode != nil {
		if err := SetDevicePropU8(sess, b, PropStillAfModeSelect, *cfg.AfMode); err != nil {
			return applied, err
		}
		record("af-mode", PropStillAfModeSelect, FormatAfModeSelect(*cfg.AfMode))
	}
	if cfg.AfArea != nil {
		if err := SetDevicePropU16(sess, b, PropStillAfAreaMode, *cfg.AfArea); err != nil {
			return applied, err
		}
		record("af-area", PropStillAfAreaMode, FormatAfAreaMode(*cfg.AfArea))
	}
	if cfg.Subject != nil {
		if err := SetDevicePropU8(sess, b, PropStillAfSubjectDetect, *cfg.Subject); err != nil {
			return applied, err
		}
		record("subject", PropStillAfSubjectDetect, SubjectDetectionName(*cfg.Subject))
	}
	if cfg.StillVR != nil {
		if err := SetDevicePropU8(sess, b, PropStillVR, *cfg.StillVR); err != nil {
			return applied, err
		}
		record("vr", PropStillVR, FormatStillVR(*cfg.StillVR))
	}
	if cfg.MovVR != nil {
		if err := SetDevicePropU8(sess, b, PropMovVR, *cfg.MovVR); err != nil {
			return applied, err
		}
		record("mov-vr", PropMovVR, FormatMovVR(*cfg.MovVR))
	}
	if cfg.MovEVR != nil {
		if err := SetDevicePropU8(sess, b, PropMovElectronicVR, *cfg.MovEVR); err != nil {
			return applied, err
		}
		val := "Off"
		if *cfg.MovEVR != 0 {
			val = "On"
		}
		record("mov-evr", PropMovElectronicVR, val)
	}
	return applied, nil
}

// ---------------- 3. Single Capture (Card or SDRAM) ----------------

// ShootOptions configures single photo capture via 0x9207.
type ShootOptions struct {
	Media     string              // "card" (p2=0) or "sdram" (p2=1)
	WithAF    bool                // false => p1=-1 no-AF, true => p1=-2 AF+shoot
	OutPath   string              // optional path to save SDRAM object when Media=="sdram"
	SDRAMOpts SDRAMCaptureOptions // optional overrides for SDRAM poll/fetch
	Progress  io.Writer
}

// ShootResult summarizes one single capture.
type ShootResult struct {
	Media   string              `json:"media"`
	WithAF  bool                `json:"with_af"`
	SDRAM   *SDRAMCaptureResult `json:"sdram,omitempty"`
	OutPath string              `json:"out_path,omitempty"`
}

// Shoot triggers one still capture (card or SDRAM). In SDRAM mode, it polls
// 0x941C for 0xC101 ObjectAddedInSdram, fetches via 0x1009 (or 0x9431+0x90C3),
// and optionally saves to OutPath.
func Shoot(sess transport.Session, b *cmds.Builder, opts ShootOptions) (*ShootResult, error) {
	media := strings.ToLower(strings.TrimSpace(opts.Media))
	if media == "" {
		media = "card"
	}
	switch media {
	case "sdram":
		sdOpts := opts.SDRAMOpts
		sdOpts.WithAF = opts.WithAF
		if sdOpts.Progress == nil {
			sdOpts.Progress = opts.Progress
		}
		capRes, err := CaptureSDRAMNEF(sess, b, sdOpts)
		if err != nil {
			return nil, err
		}
		if opts.OutPath != "" {
			if dir := filepath.Dir(opts.OutPath); dir != "" && dir != "." {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					return nil, err
				}
			}
			if err := os.WriteFile(opts.OutPath, capRes.Data, 0o644); err != nil {
				return nil, err
			}
			capRes.OutFile = opts.OutPath
		}
		return &ShootResult{Media: "sdram", WithAF: opts.WithAF, SDRAM: capRes, OutPath: opts.OutPath}, nil
	case "card":
		p1 := uint32(0xFFFFFFFF)
		if opts.WithAF {
			p1 = 0xFFFFFFFE
		}
		res, err := sess.Exec(ptpNoDataCmd(b, OpInitiateCaptureRecMedia, p1, 0))
		if err != nil {
			return nil, fmt.Errorf("0x9207(0x%x, card): %w", p1, err)
		}
		if !res.OK {
			return nil, fmt.Errorf("0x9207(0x%x, card) rejected: %s", p1, res.String())
		}
		return &ShootResult{Media: "card", WithAF: opts.WithAF}, nil
	default:
		return nil, fmt.Errorf("invalid media %q (want card|sdram)", opts.Media)
	}
}

// ---------------- 4. MC-N10 Virtual Grip & Continuous Burst ----------------

func buildMCN10AccessoryPayload() []byte {
	// 0x9455 NotifyConnectedAccessoryInfo: [u16 id=1, PTP_STR "MC-N10", u8 batt=100, u8 st=1]
	acc := []byte{0x01, 0x00}
	acc = append(acc, ptp.EncodePTPString("MC-N10")...)
	acc = append(acc, 100, 1)
	return acc
}

// StartRemoteGripSession invokes 0x9456 StartRemoteGripKeySession, handling both
// Z 8 v3.12 busy conditions:
//   - Fast 0x2019 (<2.5s): pred[47] Host-LV >31s idle block -> StopLiveView + retry.
//   - Slow 0x2019 (>=2.5s): camera entered State 1 and opened LCD/EVF confirmation
//     dialog 0x4bac (5s wait for OK press) -> re-poll up to 2 more windows.
func StartRemoteGripSession(sess transport.Session, b *cmds.Builder, progress io.Writer) error {
	stoppedLV := false
	confirmWaits := 0
	for {
		t0 := time.Now()
		res, err := sess.Exec(ptpNoDataCmd(b, OpStartRemoteGripSession))
		elapsed := time.Since(t0)
		if err != nil {
			return fmt.Errorf("0x9456 StartRemoteGripKeySession transport: %w", err)
		}
		if res.OK {
			return nil
		}
		if res.Code == ptp.RCDeviceBusy {
			if elapsed >= 2500*time.Millisecond && confirmWaits < 2 {
				confirmWaits++
				if progress != nil {
					fmt.Fprintf(progress, "[grip] 0x9456 waiting for OK confirmation on camera LCD/EVF (attempt %d/3)...\n", confirmWaits+1)
				}
				continue
			}
			if elapsed < 2500*time.Millisecond && !stoppedLV {
				stoppedLV = true
				if progress != nil {
					fmt.Fprintf(progress, "[grip] 0x9456 fast 0x2019 (pred[47] LV idle?); stopping LiveView and retrying...\n")
				}
				_ = StopLiveView(sess, b)
				time.Sleep(250 * time.Millisecond)
				continue
			}
		}
		return fmt.Errorf("0x9456 StartRemoteGripKeySession failed: %s (ensure camera is in Shooting view, exit menus, and press OK on the MC-N10 confirmation prompt)", res.String())
	}
}

// RunVirtualGripHold activates the MC-N10 virtual grip session (0x9455 + 0x9456),
// sends 0x9457([mask,0,0,0,0]), holds for duration (or invokes duringHold), and
// UNCONDITIONALLY sends 0x9457([0,0,0,0,0]) in defer even on failure.
func RunVirtualGripHold(sess transport.Session, b *cmds.Builder, mask byte, hold time.Duration, duringHold func() error) (retErr error) {
	if res, err := sess.Exec(ptpWriteCmd(b, OpNotifyAccessoryInfo, buildMCN10AccessoryPayload())); err != nil || !res.OK {
		return fmt.Errorf("0x9455 NotifyConnectedAccessoryInfo failed: err=%v %s", err, res.String())
	}
	if err := StartRemoteGripSession(sess, b, nil); err != nil {
		return err
	}
	// Register defer release BEFORE pressing any button so release is guaranteed.
	pressed := false
	defer func() {
		if !pressed {
			return
		}
		relRes, relErr := sess.Exec(ptpWriteCmd(b, OpSendRemoteGripState, []byte{0, 0, 0, 0, 0}))
		if relErr != nil || !relRes.OK {
			if retErr == nil {
				retErr = fmt.Errorf("0x9457 virtual grip release failed: err=%v %s", relErr, relRes.String())
			}
		}
	}()

	pressed = true
	if res, err := sess.Exec(ptpWriteCmd(b, OpSendRemoteGripState, []byte{mask, 0, 0, 0, 0})); err != nil || !res.OK {
		return fmt.Errorf("0x9457 press(mask=0x%02x) failed: err=%v %s", mask, err, res.String())
	}
	if hold > 0 {
		time.Sleep(hold)
	}
	if duringHold != nil {
		if err := duringHold(); err != nil {
			return err
		}
	}
	return nil
}

// BurstOptions configures continuous burst capture (CL/CH/C15/C30/C60/C120).
type BurstOptions struct {
	DriveMode    string        // CL|CH|C15|C30|C60|C120 (optional; sets 0x5013 if non-empty)
	Duration     time.Duration // timed hold duration (default 1000ms when Count==0)
	Count        uint16        // optional exact 0x5018 BurstNumber
	Media        string        // "card" (p2=0) or "sdram" (p2=1)
	UseGrip      bool          // true => MC-N10 0x9455..0x9457 S1+S2 hold; false => 0x9207(0x10) + 0x920C
	OutDir       string        // output directory for SDRAM frames when Media=="sdram"
	DrainTimeout time.Duration // SDRAM drain timeout (default 15s)
	PollInterval time.Duration // 0x941C poll interval (default 50ms)
	Progress     io.Writer
	// Hook invoked while burst hold is active (used by tests to verify defer-stop/release on failure).
	AfterStartHook func() error
}

// BurstResult summarizes a continuous burst capture and any drained SDRAM frames.
type BurstResult struct {
	DriveMode   string               `json:"drive_mode,omitempty"`
	Method      string               `json:"method"`
	Media       string               `json:"media"`
	DurationMs  int64                `json:"duration_ms"`
	Count       uint16               `json:"burst_count,omitempty"`
	StoppedOK   bool                 `json:"stopped_ok"`
	SDRAMFrames []SDRAMCaptureResult `json:"sdram_frames,omitempty"`
	OutDir      string               `json:"out_dir,omitempty"`
}

// DrainSDRAMObjects polls 0x941C for 0xC101 ObjectAddedInSdram handles and pulls
// every queued SDRAM FIFO object via 0x1009 until 0xC102 CaptureCompleteRecInSdram
// (plus one empty drain pass) or until the queue goes idle after timeout.
func DrainSDRAMObjects(sess transport.Session, b *cmds.Builder, outDir string, timeout, poll time.Duration, progress io.Writer) ([]SDRAMCaptureResult, error) {
	if timeout <= 0 {
		timeout = DefaultSDRAMTimeout
	}
	if poll <= 0 {
		poll = DefaultSDRAMPollInterval
	}
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return nil, err
		}
	}
	deadline := time.Now().Add(timeout)
	var frames []SDRAMCaptureResult
	captureComplete := false
	emptyAfterComplete := 0

	for time.Now().Before(deadline) {
		evRes, err := sess.Exec(ptpReadCmd(b, OpGetEventEx, 0))
		if err != nil {
			return frames, fmt.Errorf("0x941C drain error: %w", err)
		}
		if !evRes.OK {
			if evRes.Code == ptp.RCDeviceBusy {
				time.Sleep(poll)
				continue
			}
			return frames, fmt.Errorf("0x941C drain rejected: %s", evRes.String())
		}
		var handles []uint32
		if len(evRes.Data) >= 4 {
			evs, derr := DecodeEventsEx(evRes.Data)
			if derr != nil {
				return frames, fmt.Errorf("0x941C decode: %w", derr)
			}
			for _, ev := range evs {
				switch ev.Code {
				case 0xC101:
					if len(ev.Params) > 0 && ev.Params[0] != 0 {
						handles = append(handles, ev.Params[0])
					}
				case 0xC102:
					captureComplete = true
				case 0xC108:
					return frames, fmt.Errorf("burst interrupted by 0xC108 (params=%v)", ev.Params)
				}
			}
		}
		for _, h := range handles {
			t0 := time.Now()
			objRes, err := sess.Exec(ptpReadCmd(b, ptp.OCGetObject, h))
			if err != nil {
				return frames, fmt.Errorf("0x1009(0x%08x) failed: %w", h, err)
			}
			if !objRes.OK {
				return frames, fmt.Errorf("0x1009(0x%08x) rejected: %s", h, objRes.String())
			}
			hint, validTIFF := detectCapturedFormat(objRes.Data)
			item := SDRAMCaptureResult{
				CapturedAt:      time.Now().UTC().Format(time.RFC3339),
				ObjectHandle:    h,
				ObjectHandleHex: fmt.Sprintf("0x%08x", h),
				FetchMethod:     "0x1009_GetObject",
				ByteLen:         len(objRes.Data),
				FormatHint:      hint,
				ValidTIFFHeader: validTIFF,
				ElapsedMs:       float64(time.Since(t0).Microseconds()) / 1000.0,
				Data:            objRes.Data,
			}
			if outDir != "" {
				ext := ".nef"
				if hint == "JPEG" {
					ext = ".jpg"
				}
				path := filepath.Join(outDir, fmt.Sprintf("burst_%04d%s", len(frames)+1, ext))
				if err := os.WriteFile(path, objRes.Data, 0o644); err != nil {
					return frames, err
				}
				item.OutFile = path
			}
			frames = append(frames, item)
			if progress != nil {
				fmt.Fprintf(progress, "  SDRAM frame #%d: handle=%s %dB (%s) %s\n",
					len(frames), item.ObjectHandleHex, item.ByteLen, item.FormatHint, item.OutFile)
			}
		}
		if captureComplete && len(handles) == 0 {
			emptyAfterComplete++
			if emptyAfterComplete >= 1 {
				break
			}
		}
		if len(handles) == 0 {
			time.Sleep(poll)
		}
	}
	return frames, nil
}

// RunBurst executes a verified continuous burst capture on Z8 v3.12 with
// guaranteed stop/release in defer even if an error occurs mid-burst.
func RunBurst(sess transport.Session, b *cmds.Builder, opts BurstOptions) (res *BurstResult, retErr error) {
	media := strings.ToLower(strings.TrimSpace(opts.Media))
	if media == "" {
		media = "card"
	}
	var p2 uint32
	switch media {
	case "card":
		p2 = 0
	case "sdram":
		p2 = 1
	default:
		return nil, fmt.Errorf("invalid media %q (want card|sdram)", opts.Media)
	}

	if opts.DriveMode != "" {
		modeVal, err := ParseReleaseMode(opts.DriveMode)
		if err != nil {
			return nil, err
		}
		if err := SetDevicePropU16(sess, b, PropStillCaptureMode, modeVal); err != nil {
			return nil, fmt.Errorf("set drive mode %s: %w", opts.DriveMode, err)
		}
	}
	if opts.Count > 0 {
		if err := SetDevicePropU16(sess, b, PropBurstNumber, opts.Count); err != nil {
			return nil, fmt.Errorf("set 0x5018 BurstNumber=%d: %w", opts.Count, err)
		}
	}

	dur := opts.Duration
	if dur <= 0 && opts.Count == 0 {
		dur = time.Second
	}

	res = &BurstResult{
		DriveMode:  opts.DriveMode,
		Media:      media,
		DurationMs: dur.Milliseconds(),
		Count:      opts.Count,
		OutDir:     opts.OutDir,
	}

	if opts.UseGrip {
		res.Method = "mc-n10_grip_0x9455_0x9457"
		if err := RunVirtualGripHold(sess, b, GripBitS1|GripBitS2, dur, opts.AfterStartHook); err != nil {
			return res, err
		}
		res.StoppedOK = true
	} else if opts.Count > 0 && opts.Duration <= 0 {
		res.Method = "0x9207_burst_count"
		cr, err := sess.Exec(ptpNoDataCmd(b, OpInitiateCaptureRecMedia, 0xFFFFFFFF, p2))
		if err != nil || !cr.OK {
			return res, fmt.Errorf("0x9207(-1, %d) burst-count failed: err=%v %s", p2, err, cr.String())
		}
		res.StoppedOK = true
	} else {
		res.Method = "0x9207_hold_0x920C"
		cr, err := sess.Exec(ptpNoDataCmd(b, OpInitiateCaptureRecMedia, 0x00000010, p2))
		if err != nil || !cr.OK {
			return res, fmt.Errorf("0x9207(0x10, %d) burst hold failed: err=%v %s", p2, err, cr.String())
		}
		// Unconditionally send 0x920C(0, 0) TerminateCapture in defer even if hook/wait fails!
		terminated := false
		terminate := func() error {
			if terminated {
				return nil
			}
			terminated = true
			sr, serr := sess.Exec(ptpNoDataCmd(b, OpTerminateCapture, 0, 0))
			if serr != nil || !sr.OK {
				return fmt.Errorf("0x920C TerminateCapture failed: err=%v %s", serr, sr.String())
			}
			res.StoppedOK = true
			return nil
		}
		defer func() {
			if terr := terminate(); terr != nil && retErr == nil {
				retErr = terr
			}
		}()

		if dur > 0 {
			time.Sleep(dur)
		}
		if opts.AfterStartHook != nil {
			if err := opts.AfterStartHook(); err != nil {
				return res, err
			}
		}
		if err := terminate(); err != nil {
			return res, err
		}
	}

	if media == "sdram" {
		frames, err := DrainSDRAMObjects(sess, b, opts.OutDir, opts.DrainTimeout, opts.PollInterval, opts.Progress)
		res.SDRAMFrames = frames
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// ---------------- 5. AF / MF Control ----------------

func AfDrive(sess transport.Session, b *cmds.Builder) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpAfDrive))
	if err != nil || !res.OK {
		return fmt.Errorf("0x90C1 AfDrive failed: err=%v %s", err, res.String())
	}
	return nil
}

func AfDriveCancel(sess transport.Session, b *cmds.Builder) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpAfDriveCancel))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9206 AfDriveCancel failed: err=%v %s", err, res.String())
	}
	return nil
}

// MfDrive drives Z-mount focus motor via 0x9204 (dir: 1=Inf->Close, 2=Close->Inf; step: 1..32767).
func MfDrive(sess transport.Session, b *cmds.Builder, dir, step uint32) error {
	if (dir != 1 && dir != 2) || step == 0 || step > 32767 {
		return fmt.Errorf("0x9204 invalid dir=%d step=%d (dir=1|2, step=1..32767)", dir, step)
	}
	res, err := sess.Exec(ptpNoDataCmd(b, OpMfDrive, dir, step))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9204 MfDrive(dir=%d, step=%d) failed: err=%v %s", dir, step, err, res.String())
	}
	return nil
}

// ChangeAfArea moves the AF point via 0x9205(cx, cy).
func ChangeAfArea(sess transport.Session, b *cmds.Builder, cx, cy uint32) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpChangeAfArea, cx, cy))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9205 ChangeAfArea(%d,%d) failed: err=%v %s", cx, cy, err, res.String())
	}
	return nil
}

// StartSubjectTracking initiates tracking at (x, y) via 0x9424.
func StartSubjectTracking(sess transport.Session, b *cmds.Builder, x, y uint32) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpStartSubjectTracking, x, y))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9424 StartSubjectTracking(%d,%d) failed: err=%v %s", x, y, err, res.String())
	}
	return nil
}

// StopSubjectTracking cancels tracking via 0x9425.
func StopSubjectTracking(sess transport.Session, b *cmds.Builder) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpStopSubjectTracking))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9425 StopSubjectTracking failed: err=%v %s", err, res.String())
	}
	return nil
}

// ---------------- 6. LiveView Control & Frame Capture ----------------

func StartLiveView(sess transport.Session, b *cmds.Builder) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpStartLiveView))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9201 StartLiveView failed: err=%v %s", err, res.String())
	}
	return nil
}

func StopLiveView(sess transport.Session, b *cmds.Builder) error {
	res, err := sess.Exec(ptpNoDataCmd(b, OpEndLiveView))
	if err != nil || !res.OK {
		return fmt.Errorf("0x9202 EndLiveView failed: err=%v %s", err, res.String())
	}
	return nil
}

// LiveViewFrameResult holds a decoded 0x9428 v2.1 header and JPEG payload.
type LiveViewFrameResult struct {
	CapturedAt string           `json:"captured_at"`
	Header     LiveViewExHeader `json:"header"`
	OutFile    string           `json:"out_file,omitempty"`
	JPEG       []byte           `json:"-"`
}

// GrabLiveViewFrame fetches one 0x9428 GetLiveViewImageEx frame (optionally
// starting 0x9201 before and stopping 0x9202 in defer after).
func GrabLiveViewFrame(sess transport.Session, b *cmds.Builder, autoStart bool, settle time.Duration) (*LiveViewFrameResult, error) {
	if autoStart {
		if err := StartLiveView(sess, b); err != nil {
			return nil, err
		}
		defer func() {
			_ = StopLiveView(sess, b)
		}()
		if settle > 0 {
			time.Sleep(settle)
		}
	}
	res, err := sess.Exec(ptpReadCmd(b, OpGetLiveViewImageEx))
	if err != nil || !res.OK {
		return nil, fmt.Errorf("0x9428 GetLiveViewImageEx failed: err=%v %s", err, res.String())
	}
	hdr, jpg, err := DecodeLiveViewExHeader(res.Data)
	if err != nil {
		return nil, err
	}
	return &LiveViewFrameResult{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Header:     hdr,
		JPEG:       append([]byte(nil), jpg...),
	}, nil
}

// ParseXYPair parses "x,y" coordinate strings for --area and --track.
func ParseXYPair(s string) (uint32, uint32, error) {
	parts := strings.Split(strings.TrimSpace(s), ",")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid coordinate pair %q (want x,y)", s)
	}
	x, err1 := strconv.ParseUint(strings.TrimSpace(parts[0]), 0, 32)
	y, err2 := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("invalid coordinate pair %q (want unsigned integers x,y)", s)
	}
	return uint32(x), uint32(y), nil
}
