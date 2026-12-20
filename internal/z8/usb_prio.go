// SPDX-License-Identifier: Apache-2.0
// Clean-room host control and thermal-safe state machine for Nikon Z 8 (v3.12)
// Cool-Idle USB Transfer-Priority mode (App 0x00200019 / sys_mode 1) vs.
// Shooting Priority (sys_mode 2), plus zero-0xF001 NKNPROBE 4-zone thermal
// telemetry and pure-PTP 0xF001 cool-idle hold.
//
// Zero camera firmware bytes or lookup tables are embedded. On NKNPROBE-enabled
// cameras, NTC ADC-to-Celsius conversion reads the 2-byte s16 Q8.8 table entry
// directly from live read-only camera memory at 0x41668F40 + adc*2; on stock
// retail cameras, calibrated temperatures fall back to standard 0x94FF/0xF271.
package z8

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// Verified Nikon Z 8 (v3.12 / SC2007) RAM & S4RO telemetry/control addresses.
const (
	// Standard 16-bit PTP DevicePropCodes (0x1015).
	PropBatteryLevel   uint32 = 0x00005001 // UINT8 RO: {100,80,60,40,20,1}
	PropLiveViewStatus uint32 = 0x0000D1A2 // UINT8 RO: 0=Host LV off, 1=Host LV streaming

	// Nikon Z 8 v3.12 USB Upload/Transfer Priority & App Scheduler RAM VAs.
	Z8KVUSBPriorityID  uint32 = 0x02001DD8     // Network Menu: 0=Upload (Transfer), 1=Shooting (not exposed via stock PTP)
	Z8SysModeVA        uint64 = 0x0A03BC7388   // u32: 1=Sensor-OFF Cool/Playback/Transfer, 2=LiveView/Shooting active
	Z8AppIDVA          uint64 = 0x0A0282C170   // u32[4]: +0=AppID, +4=AppSubState (5=Transfer 0x00200019, 9=LV), +8=AppMode
	Z8UploadPrioGateVA uint64 = 0x0A032288A0   // u32 (0x0A03228430+0x470): must be 0 for predicate #0x34 (0x40391ad4)
	Z8UploadPrioTrigVA uint64 = 0x0A03228BF3   // u8  (0x0A03228430+0x7C3): set 1 to trigger predicate #0x34 -> set_80f8(1)
	Z8UploadPrioReqVA  uint64 = 0x0A032280F8   // u8  (set_80f8): consumed by App Scheduler 0x40400180 -> App 0x00200019
	Z8USBConnectedVA   uint64 = 0x0A046167E4   // u32 (0x0A04616740+0xA4): non-zero while USB MTP/PTP link active

	// Multi-Zone Thermal Telemetry (TEMPSRV, TID 19, 1 Hz) & S4RO Q8.8 NTC LUT.
	Z8ThermalRawBaseVA  uint64 = 0x0A02E60CA0 // 0x40 B: +0x02 SzTemp(s16 /16), +0x1E MainADC, +0x2A WifiADC, +0x36 CFXADC
	Z8ThermalWarnBaseVA uint64 = 0x0A02E60E00 // 0x14 B: +0x00 BodyStill, +0x04 BodyVid, +0x08 CFXStd, +0x0C CFXVid, +0x10 HotCard
	Z8ThermalNTCLUTVA   uint64 = 0x41668F40   // S4RO 1024 x s16 Q8.8 LUT (read live 2 B/channel, never embedded)

	// Battery & USB-PD Snapshot (BATTCHK, TID 55).
	Z8BattSnapVA   uint64 = 0x0A03B898D0 // 0x40 B prefix: +0x00 valid, +0x34 fine_pct, +0x38 voltage_mv
	Z8BattTempVA   uint64 = 0x0A03B89C34 // s32 active pack degC
	Z8USBPDTelemVA uint64 = 0x0A03B89C60 // 24 B: +0x08 pd_state (4=active), +0x10 pd_mv, +0x14 pd_ma

	// AppSubState & SysMode enums observed on Z 8 v3.12.
	Z8SysModeCoolIdle uint32 = 1
	Z8SysModeShooting uint32 = 2
	Z8AppSubTransfer  uint32 = 5 // App 0x00200019 USB Upload / Transfer Priority (IMX609 OFF)
	Z8AppSubLiveView  uint32 = 9 // Shooting / LiveView Clean (IMX609 ON)

	// Default thermal safety envelope (anchored 5.0 C below Nikon's 63.0 C CMOS L1 Pre-Warn).
	DefaultUSBMaxTempC     float64 = 58.0
	NikonCMOSL1PreWarnC    float64 = 63.0
	NikonCFXStdL1PreWarnC  float64 = 60.8
	DefaultUSBPrioTimeout          = 4 * time.Second
	DefaultUSBPrioPollStep         = 150 * time.Millisecond
)

// ErrThermalCeiling is returned when SetUSBPrioShooting refuses to wake the
// IMX609 sensor because the camera is at or above the configured thermal ceiling.
var ErrThermalCeiling = errors.New("thermal ceiling exceeded")

// Z8ThermalSnapshot holds 4-zone temperatures, native warning levels, and
// companion battery/USB-PD telemetry.
type Z8ThermalSnapshot struct {
	Valid         bool    `json:"valid"`
	Source        string  `json:"source"` // "nknprobe-ram", "ptp-0xf271", or "none"
	MainC         float64 `json:"main_c"`
	CMOSC         float64 `json:"cmos_c"`
	WifiC         float64 `json:"wifi_c"`
	CFXC          float64 `json:"cfx_c"`
	MaxC          float64 `json:"max_c"`
	BodyStillWarn uint32  `json:"body_still_warn"`
	BodyVideoWarn uint32  `json:"body_video_warn"`
	CFXStdWarn    uint32  `json:"cfx_std_warn"`
	CFXVidWarn    uint32  `json:"cfx_vid_warn"`
	HotCardIcon   bool    `json:"hot_card_icon"`
	BatteryValid  bool    `json:"battery_valid"`
	BatteryPct    uint32  `json:"battery_pct"`
	BatteryMV     uint32  `json:"battery_mv,omitempty"`
	BatteryTempC  int32   `json:"battery_temp_c,omitempty"`
	PDActive      bool    `json:"pd_active"`
	PDMV          uint32  `json:"pd_mv,omitempty"`
	PDMA          uint32  `json:"pd_ma,omitempty"`
}

// MaxWarnLevel returns the highest native Nikon overheat warning level (0..4).
func (t Z8ThermalSnapshot) MaxWarnLevel() uint32 {
	m := t.BodyStillWarn
	if t.BodyVideoWarn > m {
		m = t.BodyVideoWarn
	}
	if t.CFXStdWarn > m {
		m = t.CFXStdWarn
	}
	if t.CFXVidWarn > m {
		m = t.CFXVidWarn
	}
	return m
}

// Z8USBPrioStatus summarizes current Z 8 USB Transfer-Priority vs. Shooting state.
type Z8USBPrioStatus struct {
	CapturedAt   string            `json:"captured_at"`
	Mode         string            `json:"mode"` // "transfer", "sensor-off", "shooting", or "unknown"
	SensorActive bool              `json:"sensor_active"`
	NativePTP    bool              `json:"native_ptp"`
	HostLiveView uint8             `json:"host_liveview"`
	SysMode      uint32            `json:"sys_mode"`
	AppID        uint32            `json:"app_id"`
	AppSubState  uint32            `json:"app_substate"`
	AppMode      uint32            `json:"app_mode"`
	USBConnected bool              `json:"usb_connected"`
	UploadTrig   uint8             `json:"upload_trig"`
	UploadReq    uint8             `json:"upload_req"`
	UploadGate   uint32            `json:"upload_gate"`
	Thermal      Z8ThermalSnapshot `json:"thermal"`
}

// USBPrioOptions configures SetUSBPrioTransfer and SetUSBPrioShooting.
type USBPrioOptions struct {
	MaxTempC              float64       // Refusal threshold for shooting wakeup (default 58.0 C)
	ForceThermal          bool          // Bypass thermal refusal gate (unsafe; explicit opt-in only)
	VerifyTimeout         time.Duration // Verification poll timeout (default 4s)
	PollInterval          time.Duration // Verification poll step (default 150ms)
	AllowLiveViewFallback bool          // Fall back to 0x9201+0x9202 if 0xF094(1,0) does not wake sys_mode
	SkipThermalMaint      bool          // Do not open 0xF001 solely to read 0xF271 when NKNPROBE is absent
	Progress              io.Writer
}

// Z8USBPrioResult reports a mode transition outcome with before/after telemetry.
type Z8USBPrioResult struct {
	TargetMode    string           `json:"target_mode"`
	AlreadyInMode bool             `json:"already_in_mode"`
	Method        string           `json:"method"`
	StoppedHostLV bool             `json:"stopped_host_lv"`
	ElapsedMs     int64            `json:"elapsed_ms"`
	Before        *Z8USBPrioStatus `json:"before"`
	After         *Z8USBPrioStatus `json:"after"`
}

// USBPrioHoldOptions configures cool-idle hold/cooling loops.
type USBPrioHoldOptions struct {
	Duration     time.Duration // 0 = run until TargetTempC or ctx cancel
	TargetTempC  float64       // 0 = disabled; stop once MaxC <= TargetTempC
	PollInterval time.Duration // default 5s for transfer keepalive, 3s for maint hold
	Progress     io.Writer
}

// Z8USBPrioHoldSample is one timestamped temperature reading during a hold.
type Z8USBPrioHoldSample struct {
	ElapsedSec float64 `json:"elapsed_sec"`
	MainC      float64 `json:"main_c"`
	CMOSC      float64 `json:"cmos_c"`
	WifiC      float64 `json:"wifi_c"`
	CFXC       float64 `json:"cfx_c"`
	MaxC       float64 `json:"max_c"`
	SysMode    uint32  `json:"sys_mode,omitempty"`
}

// Z8USBPrioHoldResult summarizes a cool-idle hold session.
type Z8USBPrioHoldResult struct {
	Method          string                `json:"method"`
	StopReason      string                `json:"stop_reason"`
	ElapsedSec      float64               `json:"elapsed_sec"`
	StartMaxC       float64               `json:"start_max_c"`
	EndMaxC         float64               `json:"end_max_c"`
	DeltaC          float64               `json:"delta_c"`
	CoolingRateCMin float64               `json:"cooling_rate_c_per_min"`
	Samples         []Z8USBPrioHoldSample `json:"samples"`
}

func roundTemp2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100.0) / 100.0
}

func max4(a, b, c, d float64) float64 {
	m := a
	if b > m {
		m = b
	}
	if c > m {
		m = c
	}
	if d > m {
		m = d
	}
	return m
}

func classifyUSBPrioMode(sysMode, appSub uint32, nativePTP bool) (string, bool) {
	if !nativePTP {
		return "unknown", true
	}
	switch sysMode {
	case Z8SysModeCoolIdle:
		if appSub == Z8AppSubTransfer {
			return "transfer", false
		}
		return "sensor-off", false
	case Z8SysModeShooting:
		return "shooting", true
	default:
		return "unknown", sysMode != Z8SysModeCoolIdle
	}
}

// readLiveNTCLUT reads one s16 Q8.8 entry from S4RO 0x41668F40 + min(adc,1023)*2
// over zero-0xF001 NKNPROBE 0x94F0 READ_MEM.
func readLiveNTCLUT(pc *ProbeClient, adc uint16) (float64, bool) {
	if adc > 1023 {
		adc = 1023
	}
	res, err := pc.NativeMemReadEx(Z8ThermalNTCLUTVA+uint64(adc)*2, 2, 0)
	if err != nil || res.Faulted || len(res.Data) < 2 {
		return 0, false
	}
	q88 := int16(binary.LittleEndian.Uint16(res.Data[:2]))
	return roundTemp2(float64(q88) / 256.0), true
}

func readThermalViaF271(sess transport.Session, b *cmds.Builder, autoMaint bool) (Z8ThermalSnapshot, error) {
	var snap Z8ThermalSnapshot
	snap.Source = "none"
	err := transport.ExecWithMaint(sess, b, autoMaint, func() error {
		res, err := sess.Exec(b.MemRead(0xf271, 1, 0, 0))
		if err != nil {
			return err
		}
		if !DualLayerOK(res) {
			return fmt.Errorf("0xF271 rejected: %s", res.String())
		}
		temps := cmds.DecodeTemperatureRecord(res.Data)
		if len(temps) == 0 {
			return fmt.Errorf("0xF271 returned no valid temperature channels (%dB)", len(res.Data))
		}
		snap.Valid = true
		snap.Source = "ptp-0xf271"
		if len(temps) >= 1 {
			snap.MainC = roundTemp2(temps[0])
		}
		if len(temps) >= 2 {
			snap.CMOSC = roundTemp2(temps[1])
		}
		if len(temps) >= 3 {
			snap.WifiC = roundTemp2(temps[2])
		}
		if len(temps) >= 4 {
			snap.CFXC = roundTemp2(temps[3])
		}
		snap.MaxC = roundTemp2(max4(snap.MainC, snap.CMOSC, snap.WifiC, snap.CFXC))
		return nil
	})
	return snap, err
}

// ReadUSBPrioStatus reads the live Z 8 USB Transfer-Priority vs. Shooting state
// and 4-zone thermal telemetry. When NKNPROBE.BIN is loaded, every read uses
// zero-0xF001 0x94F0 READ_MEM so status inspection never opens Maintenance Mode
// or wakes the IMX609 sensor.
func ReadUSBPrioStatus(sess transport.Session, b *cmds.Builder, allowMaintFallback bool) (*Z8USBPrioStatus, error) {
	st := &Z8USBPrioStatus{
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Mode:       "unknown",
		Thermal:    Z8ThermalSnapshot{Source: "none"},
	}

	if lvData, err := GetDeviceProp(sess, b, PropLiveViewStatus); err == nil && len(lvData) >= 1 {
		st.HostLiveView = lvData[0]
	}

	pc := NewProbeClient(sess, b)
	_, probeOK := pc.ProbeNativePTP()
	if probeOK && pc.NativePTPActive() {
		st.NativePTP = true
		rd := func(va uint64, n uint32) ([]byte, bool) {
			r, err := pc.NativeMemReadEx(va, n, NKNMemFlagDCacheClnInv)
			if err != nil || r.Faulted || uint32(len(r.Data)) < n {
				return nil, false
			}
			return r.Data, true
		}

		if d, ok := rd(Z8SysModeVA, 4); ok {
			st.SysMode = binary.LittleEndian.Uint32(d[:4])
		}
		if d, ok := rd(Z8AppIDVA, 16); ok {
			st.AppID = binary.LittleEndian.Uint32(d[0:4])
			st.AppSubState = binary.LittleEndian.Uint32(d[4:8])
			st.AppMode = binary.LittleEndian.Uint32(d[8:12])
		}
		if d, ok := rd(Z8UploadPrioTrigVA, 1); ok {
			st.UploadTrig = d[0]
		}
		if d, ok := rd(Z8UploadPrioReqVA, 1); ok {
			st.UploadReq = d[0]
		}
		if d, ok := rd(Z8UploadPrioGateVA, 4); ok {
			st.UploadGate = binary.LittleEndian.Uint32(d[:4])
		}
		if d, ok := rd(Z8USBConnectedVA, 4); ok {
			st.USBConnected = binary.LittleEndian.Uint32(d[:4]) != 0
		}

		st.Mode, st.SensorActive = classifyUSBPrioMode(st.SysMode, st.AppSubState, true)

		// Decode 4-zone TEMPSRV raw DRAM struct without touching 0xF001.
		if raw, ok := rd(Z8ThermalRawBaseVA, 0x40); ok {
			szRaw := int16(binary.LittleEndian.Uint16(raw[0x02:0x04]))
			mainADC := binary.LittleEndian.Uint16(raw[0x1E:0x20])
			wifiADC := binary.LittleEndian.Uint16(raw[0x2A:0x2C])
			cfxADC := binary.LittleEndian.Uint16(raw[0x36:0x38])

			st.Thermal.Source = "nknprobe-ram"
			st.Thermal.CMOSC = roundTemp2(float64(szRaw) / 16.0)
			mainOK := false
			wifiOK := false
			cfxOK := false
			if v, ok := readLiveNTCLUT(pc, mainADC); ok {
				st.Thermal.MainC = v
				mainOK = true
			}
			if v, ok := readLiveNTCLUT(pc, wifiADC); ok {
				st.Thermal.WifiC = v
				wifiOK = true
			}
			if v, ok := readLiveNTCLUT(pc, cfxADC); ok {
				st.Thermal.CFXC = v
				cfxOK = true
			}
			if mainOK || wifiOK || cfxOK || szRaw != 0 {
				st.Thermal.Valid = true
				st.Thermal.MaxC = roundTemp2(max4(st.Thermal.MainC, st.Thermal.CMOSC, st.Thermal.WifiC, st.Thermal.CFXC))
			}
		}
		if warn, ok := rd(Z8ThermalWarnBaseVA, 0x14); ok {
			st.Thermal.BodyStillWarn = binary.LittleEndian.Uint32(warn[0x00:0x04])
			st.Thermal.BodyVideoWarn = binary.LittleEndian.Uint32(warn[0x04:0x08])
			st.Thermal.CFXStdWarn = binary.LittleEndian.Uint32(warn[0x08:0x0C])
			st.Thermal.CFXVidWarn = binary.LittleEndian.Uint32(warn[0x0C:0x10])
			st.Thermal.HotCardIcon = warn[0x10] != 0
		}
		if snap, ok := rd(Z8BattSnapVA, 0x40); ok && snap[0] != 0 {
			st.Thermal.BatteryValid = true
			st.Thermal.BatteryPct = binary.LittleEndian.Uint32(snap[0x34:0x38])
			st.Thermal.BatteryMV = binary.LittleEndian.Uint32(snap[0x38:0x3C])
		}
		if btemp, ok := rd(Z8BattTempVA, 4); ok {
			st.Thermal.BatteryTempC = int32(binary.LittleEndian.Uint32(btemp[:4]))
		}
		if pd, ok := rd(Z8USBPDTelemVA, 24); ok {
			st.Thermal.PDActive = binary.LittleEndian.Uint32(pd[0x08:0x0C]) == 4
			st.Thermal.PDMV = binary.LittleEndian.Uint32(pd[0x10:0x14])
			st.Thermal.PDMA = binary.LittleEndian.Uint32(pd[0x14:0x18])
		}
		return st, nil
	}

	// Stock retail camera fallback (no NKNPROBE.BIN).
	if batt, err := GetDeviceProp(sess, b, PropBatteryLevel); err == nil && len(batt) >= 1 {
		st.Thermal.BatteryValid = true
		st.Thermal.BatteryPct = uint32(batt[0])
	}
	if allowMaintFallback {
		if snap, err := readThermalViaF271(sess, b, true); err == nil {
			snap.BatteryValid = st.Thermal.BatteryValid
			snap.BatteryPct = st.Thermal.BatteryPct
			st.Thermal = snap
		}
	}
	return st, nil
}

// SetUSBPrioTransfer places the Nikon Z 8 into cool sensor-off USB Transfer
// Priority mode (App 0x00200019, sys_mode = 1, IMX609 + SLVS-EC powered down).
// It stops host LiveView first (0x9202) if active, writes the single volatile
// DRAM trigger byte 0x0A03228BF3 = 1 via 0xF001->0xF033->0xF002 so Nikon's own
// predicate #0x34 (0x40391ad4) transitions to App 0x00200019 cleanly, and
// verifies sys_mode == 1 readback. Zero NOR writes, zero firmware patches.
func SetUSBPrioTransfer(sess transport.Session, b *cmds.Builder, opts USBPrioOptions) (*Z8USBPrioResult, error) {
	t0 := time.Now()
	timeout := opts.VerifyTimeout
	if timeout <= 0 {
		timeout = DefaultUSBPrioTimeout
	}
	pollStep := opts.PollInterval
	if pollStep <= 0 {
		pollStep = DefaultUSBPrioPollStep
	}

	before, err := ReadUSBPrioStatus(sess, b, !opts.SkipThermalMaint)
	if err != nil {
		return nil, err
	}
	res := &Z8USBPrioResult{
		TargetMode: "transfer",
		Before:     before,
	}

	if before.HostLiveView != 0 {
		if err := StopLiveView(sess, b); err == nil {
			res.StoppedHostLV = true
		}
	}

	if before.NativePTP && before.Mode == "transfer" && !before.SensorActive {
		res.AlreadyInMode = true
		res.Method = "noop-already-transfer"
		res.After = before
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, nil
	}

	if before.NativePTP && before.UploadGate != 0 {
		return res, fmt.Errorf("cannot enter USB Transfer Priority: camera GUI gate 0x%010x = 0x%x (exit active menu/capture first)",
			Z8UploadPrioGateVA, before.UploadGate)
	}

	// Trigger Nikon's native Upload Priority predicate #0x34 (0x40391ad4) via
	// 0xF001 -> 0xF033(0x0A03228BF3 = 0x01) -> 0xF002. Closing 0xF002 wakes
	// Nikon's GUI state machine, which consumes 0x0A03228BF3 -> 0x0A032280F8
	// -> App 0x00200019 and auto-clears both flags to 0.
	wCmd := b.AddrWrite(Z8UploadPrioTrigVA, []byte{0x01})
	if why := wCmd.Blocked(); why != "" {
		return res, fmt.Errorf("0xF033 trigger blocked: %s", why)
	}
	err = transport.ExecWithMaint(sess, b, true, func() error {
		wRes, wErr := sess.Exec(wCmd)
		if wErr != nil {
			return wErr
		}
		if !DualLayerOK(wRes) {
			return fmt.Errorf("0xF033(0x%010x) rejected: %s", Z8UploadPrioTrigVA, wRes.String())
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("enter USB Transfer Priority failed: %w", err)
	}
	res.Method = "native-app-0x00200019"

	if !before.NativePTP {
		// Stock camera without NKNPROBE cannot poll RAM readback zero-maint;
		// allow GUI transition to settle and return without re-opening 0xF001.
		time.Sleep(350 * time.Millisecond)
		after, _ := ReadUSBPrioStatus(sess, b, false)
		res.After = after
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, nil
	}

	deadline := time.Now().Add(timeout)
	var after *Z8USBPrioStatus
	for {
		after, err = ReadUSBPrioStatus(sess, b, false)
		if err == nil && !after.SensorActive && after.SysMode == Z8SysModeCoolIdle {
			res.After = after
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, nil
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(pollStep)
	}
	res.After = after
	res.ElapsedMs = time.Since(t0).Milliseconds()
	if after == nil {
		return res, fmt.Errorf("USB Transfer Priority transition unverified after %s (readback error: %v)", timeout, err)
	}
	return res, fmt.Errorf("USB Transfer Priority transition did not settle within %s (sys_mode=%d app_sub=%d trig=%d req=%d)",
		timeout, after.SysMode, after.AppSubState, after.UploadTrig, after.UploadReq)
}

// SetUSBPrioShooting wakes the Nikon Z 8 out of cool Transfer Priority back to
// Shooting mode (sys_mode = 2, IMX609 active) ONLY after verifying the camera
// is below the thermal ceiling (default 58.0 C, 5 C below Nikon L1 Pre-Warn)
// and has zero active Nikon overheat warnings.
func SetUSBPrioShooting(sess transport.Session, b *cmds.Builder, opts USBPrioOptions) (*Z8USBPrioResult, error) {
	t0 := time.Now()
	maxTemp := opts.MaxTempC
	if maxTemp <= 0 {
		maxTemp = DefaultUSBMaxTempC
	}
	timeout := opts.VerifyTimeout
	if timeout <= 0 {
		timeout = DefaultUSBPrioTimeout
	}
	pollStep := opts.PollInterval
	if pollStep <= 0 {
		pollStep = DefaultUSBPrioPollStep
	}

	before, err := ReadUSBPrioStatus(sess, b, !opts.SkipThermalMaint)
	if err != nil {
		return nil, err
	}
	res := &Z8USBPrioResult{
		TargetMode: "shooting",
		Before:     before,
	}

	// Hard Thermal Gate before waking IMX609.
	if !opts.ForceThermal && before.Thermal.Valid {
		if before.Thermal.MaxWarnLevel() >= 1 {
			return res, fmt.Errorf("%w: native Nikon overheat warning active (body_still=%d body_vid=%d cfx_std=%d cfx_vid=%d, max=%.2f C); keep camera in transfer mode to cool",
				ErrThermalCeiling, before.Thermal.BodyStillWarn, before.Thermal.BodyVideoWarn,
				before.Thermal.CFXStdWarn, before.Thermal.CFXVidWarn, before.Thermal.MaxC)
		}
		if before.Thermal.MaxC >= maxTemp || before.Thermal.CMOSC >= maxTemp {
			return res, fmt.Errorf("%w: camera temp %.2f C (CMOS %.2f C, Main %.2f C, CFX %.2f C) >= limit %.2f C; keep camera in transfer mode to cool",
				ErrThermalCeiling, before.Thermal.MaxC, before.Thermal.CMOSC, before.Thermal.MainC, before.Thermal.CFXC, maxTemp)
		}
	}

	if before.NativePTP && before.Mode == "shooting" && before.SensorActive {
		res.AlreadyInMode = true
		res.Method = "noop-already-shooting"
		res.After = before
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, nil
	}

	// Primary zero-dialog pure-PTP wakeup: 0xF001 -> 0x94FD 0xF094(mode=1, sub=0) -> 0xF002.
	// S4.BIN 0x4080736c(1) calls 0x40fa0ed4() and waits for sensor/AE/AF ready.
	wakeCmd := b.Raw(0x94fd, []uint32{0xf094, 1, 0, 0, 0}, nil)
	wakeCmd.Danger = false
	wakeCmd.Desc = "Z8 0xF094 wake sensor/shooting mode (1, 0)"
	err = transport.ExecWithMaint(sess, b, true, func() error {
		wRes, wErr := sess.Exec(wakeCmd)
		if wErr != nil {
			return wErr
		}
		if !DualLayerOK(wRes) {
			return fmt.Errorf("0xF094(1,0) rejected: %s", wRes.String())
		}
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("wake shooting mode via 0xF094(1,0) failed: %w", err)
	}
	res.Method = "ptp-0xf094-mode1"

	if !before.NativePTP {
		time.Sleep(350 * time.Millisecond)
		after, _ := ReadUSBPrioStatus(sess, b, false)
		res.After = after
		res.ElapsedMs = time.Since(t0).Milliseconds()
		return res, nil
	}

	deadline := time.Now().Add(timeout)
	fallbackTried := false
	fallbackAfter := time.Now().Add(timeout / 2)
	var after *Z8USBPrioStatus
	for {
		after, err = ReadUSBPrioStatus(sess, b, false)
		if err == nil && after.SensorActive && after.SysMode == Z8SysModeShooting {
			res.After = after
			res.ElapsedMs = time.Since(t0).Milliseconds()
			return res, nil
		}
		if opts.AllowLiveViewFallback && !fallbackTried && time.Now().After(fallbackAfter) {
			fallbackTried = true
			if StartLiveView(sess, b) == nil {
				lvSettle := 250 * time.Millisecond
				if timeout < 500*time.Millisecond {
					lvSettle = pollStep
				}
				time.Sleep(lvSettle)
				_ = StopLiveView(sess, b)
				res.Method = "ptp-0xf094+lv-pulse"
				// Immediately re-sample status after LV pulse instead of letting
				// deadline expire before observing the fallback result.
				if after2, err2 := ReadUSBPrioStatus(sess, b, false); err2 == nil {
					after = after2
					if after.SensorActive && after.SysMode == Z8SysModeShooting {
						res.After = after
						res.ElapsedMs = time.Since(t0).Milliseconds()
						return res, nil
					}
				}
			}
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(pollStep)
	}
	res.After = after
	res.ElapsedMs = time.Since(t0).Milliseconds()
	if after == nil {
		return res, fmt.Errorf("shooting wakeup unverified after %s (readback error: %v)", timeout, err)
	}
	return res, fmt.Errorf("shooting wakeup did not reach sys_mode=2 within %s (sys_mode=%d app_sub=%d)",
		timeout, after.SysMode, after.AppSubState)
}

// HoldTransferCool enters persistent App 0x00200019 Transfer Priority and runs
// lightweight zero-0xF001 keepalive thermal polls until ctx cancels, Duration
// elapses, or MaxC drops to TargetTempC. Keeping an active PTP session with
// periodic lightweight reads prevents Nikon's c3 Standby Timer from suspending
// SC2007 (0xe00002ed) during extended bench cool-down.
func HoldTransferCool(ctx context.Context, sess transport.Session, b *cmds.Builder, opts USBPrioHoldOptions) (*Z8USBPrioHoldResult, error) {
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 5 * time.Second
	}
	if _, err := SetUSBPrioTransfer(sess, b, USBPrioOptions{Progress: opts.Progress}); err != nil {
		return nil, err
	}
	return runCoolHoldLoop(ctx, "transfer-keepalive", opts.Duration, opts.TargetTempC, poll, opts.Progress, func() (Z8USBPrioHoldSample, error) {
		st, err := ReadUSBPrioStatus(sess, b, false)
		if err != nil {
			return Z8USBPrioHoldSample{}, err
		}
		return Z8USBPrioHoldSample{
			MainC:   st.Thermal.MainC,
			CMOSC:   st.Thermal.CMOSC,
			WifiC:   st.Thermal.WifiC,
			CFXC:    st.Thermal.CFXC,
			MaxC:    st.Thermal.MaxC,
			SysMode: st.SysMode,
		}, nil
	})
}

// HoldCoolMaint holds a pure stock Nikon PTP 0x94FD 0xF001 (AreaOpen) session
// open, which natively invokes 0x4080736c(0) -> 0x40fa1c18(1) to power down the
// IMX609 sensor with zero RAM writes (compatible with 100% unmodded retail Z 8),
// polls 0x94FF/0xF271 temperatures, and unconditionally closes 0xF002 in defer.
func HoldCoolMaint(ctx context.Context, sess transport.Session, b *cmds.Builder, opts USBPrioHoldOptions) (*Z8USBPrioHoldResult, error) {
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 3 * time.Second
	}
	if res, err := sess.Exec(b.AreaOpen()); err != nil || !DualLayerOK(res) {
		return nil, fmt.Errorf("0xF001 AreaOpen failed: err=%v %s", err, res.String())
	}
	defer func() {
		_, _ = sess.Exec(b.AreaClose())
	}()

	return runCoolHoldLoop(ctx, "ptp-0xf001-maint-hold", opts.Duration, opts.TargetTempC, poll, opts.Progress, func() (Z8USBPrioHoldSample, error) {
		snap, err := readThermalViaF271(sess, b, false)
		if err != nil {
			return Z8USBPrioHoldSample{}, err
		}
		return Z8USBPrioHoldSample{
			MainC:   snap.MainC,
			CMOSC:   snap.CMOSC,
			WifiC:   snap.WifiC,
			CFXC:    snap.CFXC,
			MaxC:    snap.MaxC,
			SysMode: Z8SysModeCoolIdle,
		}, nil
	})
}

func runCoolHoldLoop(
	ctx context.Context,
	method string,
	duration time.Duration,
	targetTempC float64,
	poll time.Duration,
	progress io.Writer,
	sampleFn func() (Z8USBPrioHoldSample, error),
) (*Z8USBPrioHoldResult, error) {
	t0 := time.Now()
	out := &Z8USBPrioHoldResult{
		Method:     method,
		StopReason: "cancelled",
	}
	var deadline time.Time
	if duration > 0 {
		deadline = t0.Add(duration)
	}

	finalize := func(reason string) *Z8USBPrioHoldResult {
		out.StopReason = reason
		out.ElapsedSec = roundTemp2(time.Since(t0).Seconds())
		if len(out.Samples) > 0 {
			out.StartMaxC = out.Samples[0].MaxC
			out.EndMaxC = out.Samples[len(out.Samples)-1].MaxC
			out.DeltaC = roundTemp2(out.EndMaxC - out.StartMaxC)
			if out.ElapsedSec >= 1.0 {
				out.CoolingRateCMin = roundTemp2((out.EndMaxC - out.StartMaxC) / (out.ElapsedSec / 60.0))
			}
		}
		return out
	}

	for {
		s, err := sampleFn()
		if err != nil {
			if len(out.Samples) > 0 {
				return finalize("poll-error"), err
			}
			return nil, err
		}
		s.ElapsedSec = roundTemp2(time.Since(t0).Seconds())
		out.Samples = append(out.Samples, s)
		if progress != nil {
			fmt.Fprintf(progress, "[usb-prio:%s] t=%5.1fs  CMOS=%.2fC  Main=%.2fC  CFX=%.2fC  Wifi=%.2fC  Max=%.2fC\n",
				method, s.ElapsedSec, s.CMOSC, s.MainC, s.CFXC, s.WifiC, s.MaxC)
		}
		if targetTempC > 0 && s.MaxC > 0 && s.MaxC <= targetTempC {
			return finalize("target-temp-reached"), nil
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return finalize("duration-complete"), nil
		}

		wait := poll
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return finalize("duration-complete"), nil
			}
			if rem < wait {
				wait = rem
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return finalize("cancelled"), nil
		case <-timer.C:
		}
	}
}

// USBPrioPreserveOptions configures PreserveTransferPriority and WithUSBPrioPreserve.
type USBPrioPreserveOptions struct {
	KeepAwake     bool          // Opt-out: skip status probe and transfer-priority restore completely
	VerifyTimeout time.Duration // Transfer-priority restore verify timeout (default DefaultUSBPrioTimeout)
	PollInterval  time.Duration // Transfer-priority restore poll step (default DefaultUSBPrioPollStep)
	Progress      io.Writer     // Optional diagnostic/warning writer (use os.Stderr on CLI to keep JSON stdout clean)
}

// USBPrioPreserveOutcome records the pre-operation USB priority state and
// whether cool Transfer Priority was restored upon exit.
type USBPrioPreserveOutcome struct {
	Skipped        bool   `json:"skipped"`
	NativePTP      bool   `json:"native_ptp"`
	StartedInCool  bool   `json:"started_in_cool"`
	InitialMode    string `json:"initial_mode,omitempty"`
	RestoreAttempt bool   `json:"restore_attempted"`
	Restored       bool   `json:"restored"`
	RestoreMethod  string `json:"restore_method,omitempty"`
	RestoreErr     error  `json:"-"`
}

// PreserveTransferPriority inspects camera USB priority zero-0xF001 via
// NKNPROBE before a 0xF001/0xF002 maintenance command (which wakes sys_mode=2
// on 0xF002 close). If the camera was in cool Transfer Priority ("transfer"),
// the returned restore callback restores Transfer Priority via SetUSBPrioTransfer
// (idempotent; safe to defer). On stock non-NKNPROBE bodies, when already in
// shooting/other modes, or when opts.KeepAwake is true, restore is a safe no-op
// with zero extra 0xF001 calls.
func PreserveTransferPriority(sess transport.Session, b *cmds.Builder, opts USBPrioPreserveOptions) (func() *USBPrioPreserveOutcome, *USBPrioPreserveOutcome) {
	out := &USBPrioPreserveOutcome{}
	if opts.KeepAwake || sess == nil {
		out.Skipped = true
		return func() *USBPrioPreserveOutcome { return out }, out
	}
	if b == nil {
		b = &cmds.Builder{}
	}

	// Strictly zero-0xF001 check (allowMaintFallback=false) so stock retail
	// bodies without NKNPROBE never incur an extra 0xF001/0xF002 round-trip.
	st, err := ReadUSBPrioStatus(sess, b, false)
	if err != nil || st == nil || !st.NativePTP {
		return func() *USBPrioPreserveOutcome { return out }, out
	}
	out.NativePTP = true
	out.InitialMode = st.Mode
	if st.Mode != "transfer" {
		return func() *USBPrioPreserveOutcome { return out }, out
	}
	out.StartedInCool = true

	var once sync.Once
	restore := func() *USBPrioPreserveOutcome {
		once.Do(func() {
			out.RestoreAttempt = true
			res, rerr := SetUSBPrioTransfer(sess, b, USBPrioOptions{
				VerifyTimeout:    opts.VerifyTimeout,
				PollInterval:     opts.PollInterval,
				SkipThermalMaint: true,
				Progress:         opts.Progress,
			})
			if rerr != nil {
				out.RestoreErr = rerr
				if opts.Progress != nil {
					fmt.Fprintf(opts.Progress, "[usb-prio] warning: failed to restore cool Transfer Priority: %v\n", rerr)
				}
				return
			}
			out.Restored = true
			if res != nil {
				out.RestoreMethod = res.Method
				if opts.Progress != nil && !res.AlreadyInMode {
					fmt.Fprintf(opts.Progress, "[usb-prio] restored cool Transfer Priority (sys_mode=1, %d ms)\n", res.ElapsedMs)
				}
			}
		})
		return out
	}
	return restore, out
}

// WithUSBPrioPreserve runs fn while preserving cool Transfer Priority if the
// camera started in "transfer" mode before fn executed. Restoration always runs
// in defer even when fn returns an error, without masking fn's returned error.
func WithUSBPrioPreserve(sess transport.Session, b *cmds.Builder, opts USBPrioPreserveOptions, fn func() error) (*USBPrioPreserveOutcome, error) {
	if fn == nil {
		return &USBPrioPreserveOutcome{Skipped: true}, nil
	}
	restore, out := PreserveTransferPriority(sess, b, opts)
	defer restore()
	err := fn()
	return out, err
}

// Helper to verify PTP OK status for raw subcodes in unit tests.
func isPTPOK(res transport.Result) bool {
	return res.OK && res.Code == ptp.RCOK
}
