// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

type mockUSBPrioSession struct {
	nativePTP    bool
	hostLV       uint8
	sysMode      uint32
	appID        uint32
	appSubState  uint32
	appMode      uint32
	usbConnected uint32
	uploadTrig   uint8
	uploadReq    uint8
	uploadGate   uint32

	// Thermal & battery fields
	cmosRaw       int16 // raw / 16.0 C
	mainADC       uint16
	wifiADC       uint16
	cfxADC        uint16
	lutQ88        map[uint16]int16
	bodyStillWarn uint32
	bodyVidWarn   uint32
	cfxStdWarn    uint32
	cfxVidWarn    uint32
	hotCardIcon   uint8
	battPct       uint32
	battMV        uint32
	battTempC     int32
	pdState       uint32
	pdMV          uint32
	pdMA          uint32

	// Counters & hooks
	f001Calls    int
	f002Calls    int
	f033Calls    int
	f094Mode1    int
	endLVCalls   int
	startLVCalls int
	f271Calls    int
	maintOpen    bool
	coolStep        int
	failF094Wake    bool
	wakeOnF002Close bool
	nknInfoCalls    int
	f04cCalls       int
	f04aCalls       int
	failF04C        bool
}

func newMockUSBPrioSession(nativePTP bool) *mockUSBPrioSession {
	return &mockUSBPrioSession{
		nativePTP:    nativePTP,
		sysMode:      Z8SysModeShooting,
		appID:        1,
		appSubState:  Z8AppSubLiveView,
		appMode:      0,
		usbConnected: 1,
		cmosRaw:      int16(46.5 * 16), // 46.50 C
		mainADC:      310,
		wifiADC:      330,
		cfxADC:       320,
		lutQ88: map[uint16]int16{
			310: int16(48.0 * 256),
			330: int16(44.0 * 256),
			320: int16(45.5 * 256),
		},
		battPct:   86,
		battMV:    8180,
		battTempC: 32,
		pdState:   4,
		pdMV:      9000,
		pdMA:      3000,
	}
}

func (m *mockUSBPrioSession) Close() error { return nil }

func (m *mockUSBPrioSession) buildThermalRaw() []byte {
	buf := make([]byte, 0x40)
	binary.LittleEndian.PutUint16(buf[0x02:0x04], uint16(m.cmosRaw))
	binary.LittleEndian.PutUint16(buf[0x1E:0x20], m.mainADC)
	binary.LittleEndian.PutUint16(buf[0x2A:0x2C], m.wifiADC)
	binary.LittleEndian.PutUint16(buf[0x36:0x38], m.cfxADC)
	return buf
}

func (m *mockUSBPrioSession) buildThermalWarn() []byte {
	buf := make([]byte, 0x14)
	binary.LittleEndian.PutUint32(buf[0x00:0x04], m.bodyStillWarn)
	binary.LittleEndian.PutUint32(buf[0x04:0x08], m.bodyVidWarn)
	binary.LittleEndian.PutUint32(buf[0x08:0x0C], m.cfxStdWarn)
	binary.LittleEndian.PutUint32(buf[0x0C:0x10], m.cfxVidWarn)
	buf[0x10] = m.hotCardIcon
	return buf
}

func (m *mockUSBPrioSession) buildF271() []byte {
	buf := make([]byte, 40)
	mainC := float64(m.lutQ88[m.mainADC]) / 256.0
	cmosC := float64(m.cmosRaw) / 16.0
	wifiC := float64(m.lutQ88[m.wifiADC]) / 256.0
	cfxC := float64(m.lutQ88[m.cfxADC]) / 256.0
	if m.coolStep > 0 {
		drop := float64(m.coolStep) * 2.0
		mainC -= drop
		cmosC -= drop
		wifiC -= drop
		cfxC -= drop
	}
	binary.BigEndian.PutUint16(buf[0:2], uint16(int16(mainC*256)))
	binary.BigEndian.PutUint16(buf[2:4], uint16(int16(cmosC*256)))
	binary.BigEndian.PutUint16(buf[4:6], uint16(int16(wifiC*256)))
	binary.BigEndian.PutUint16(buf[6:8], uint16(int16(cfxC*256)))
	return buf
}

func (m *mockUSBPrioSession) Exec(c cmds.Command) (transport.Result, error) {
	switch c.Wire.Code {
	case ptp.OCGetDevicePropValue:
		if len(c.Wire.Params) == 0 {
			return transport.Result{OK: false, Code: ptp.RCInvalidParameter}, nil
		}
		switch c.Wire.Params[0] {
		case PropLiveViewStatus:
			return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte{m.hostLV}}, nil
		case PropBatteryLevel:
			return transport.Result{OK: true, Code: ptp.RCOK, Data: []byte{uint8(m.battPct)}}, nil
		default:
			return transport.Result{OK: false, Code: ptp.RCDevicePropNotSupported}, nil
		}
	case OpStartLiveView:
		m.startLVCalls++
		m.hostLV = 1
		m.sysMode = Z8SysModeShooting
		m.appSubState = Z8AppSubLiveView
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case OpEndLiveView:
		m.endLVCalls++
		m.hostLV = 0
		return transport.Result{OK: true, Code: ptp.RCOK}, nil
	case 0x94fd:
		if len(c.Wire.Params) > 0 {
			switch c.Wire.Params[0] {
			case 0xf001:
				m.f001Calls++
				m.maintOpen = true
				return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
			case 0xf002:
				m.f002Calls++
				m.maintOpen = false
				// Simulate Nikon GUI state machine waking on 0xF002 close.
				if m.uploadTrig == 1 && m.uploadGate == 0 && m.usbConnected != 0 {
					m.uploadTrig = 0
					m.uploadReq = 0
					m.sysMode = Z8SysModeCoolIdle
					m.appSubState = Z8AppSubTransfer
				} else if m.wakeOnF002Close {
					m.sysMode = Z8SysModeShooting
					m.appSubState = Z8AppSubLiveView
				}
				return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
			case 0xf094:
				if len(c.Wire.Params) >= 2 && c.Wire.Params[1] == 1 {
					m.f094Mode1++
					if !m.failF094Wake {
						m.sysMode = Z8SysModeShooting
						m.appSubState = Z8AppSubLiveView
					}
				}
				return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
			}
		}
	case 0x94fe:
		if len(c.Wire.Params) >= 4 && c.Wire.Params[0] == 0xf033 {
			m.f033Calls++
			addr := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			if addr == Z8UploadPrioTrigVA && len(c.Wire.Payload) >= 1 {
				m.uploadTrig = c.Wire.Payload[0]
			}
			return transport.Result{OK: true, Code: ptp.RCOK, Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
		}
	case 0x94ff:
		if len(c.Wire.Params) >= 1 {
			switch c.Wire.Params[0] {
			case 0xf271:
				m.f271Calls++
				if !m.maintOpen {
					return transport.Result{OK: false, Code: 0xa004}, nil
				}
				data := m.buildF271()
				m.coolStep++
				return transport.Result{OK: true, Code: ptp.RCOK, Data: data, Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
			case 0xf04c:
				m.f04cCalls++
				if !m.maintOpen {
					return transport.Result{OK: false, Code: 0xa004}, nil
				}
				if m.failF04C {
					return transport.Result{OK: false, Code: ptp.RCGeneralError, Params: []uint32{uint32(ptp.RCGeneralError), 0, 0, 0, 0}}, nil
				}
				return transport.Result{OK: true, Code: ptp.RCOK, Data: make([]byte, 60), Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
			case 0xf04a:
				m.f04aCalls++
				if !m.maintOpen {
					return transport.Result{OK: false, Code: 0xa004}, nil
				}
				return transport.Result{OK: true, Code: ptp.RCOK, Data: make([]byte, 56), Params: []uint32{uint32(ptp.RCOK), 0, 0, 0, 0}}, nil
			}
		}
	case NKNPTPOpIn:
		if !m.nativePTP {
			return transport.Result{OK: false, Code: ptp.RCOperationNotSupported}, nil
		}
		sub := c.Wire.Params[0]
		switch sub {
		case NKNPTPInInfo:
			m.nknInfoCalls++
			data := EncodeNativePTPInfo(NativePTPInfo{
				OvlState: NKNPrbStProbeLoaded | NKNPrbStPTPExtOn,
				MboxVA:   NKNProbeMboxVA,
			})
			return transport.Result{OK: true, Code: ptp.RCOK, Data: data, Params: []uint32{NKNPTPInfoSize}}, nil
		case NKNPTPInReadMem:
			va := uint64(c.Wire.Params[1]) | (uint64(c.Wire.Params[2]) << 32)
			ln := c.Wire.Params[3]
			var out []byte
			switch {
			case va == Z8SysModeVA:
				out = make([]byte, 4)
				binary.LittleEndian.PutUint32(out, m.sysMode)
			case va == Z8AppIDVA:
				out = make([]byte, 16)
				binary.LittleEndian.PutUint32(out[0:4], m.appID)
				binary.LittleEndian.PutUint32(out[4:8], m.appSubState)
				binary.LittleEndian.PutUint32(out[8:12], m.appMode)
			case va == Z8UploadPrioTrigVA:
				out = []byte{m.uploadTrig}
			case va == Z8UploadPrioReqVA:
				out = []byte{m.uploadReq}
			case va == Z8UploadPrioGateVA:
				out = make([]byte, 4)
				binary.LittleEndian.PutUint32(out, m.uploadGate)
			case va == Z8USBConnectedVA:
				out = make([]byte, 4)
				binary.LittleEndian.PutUint32(out, m.usbConnected)
			case va == Z8ThermalRawBaseVA:
				out = m.buildThermalRaw()
			case va == Z8ThermalWarnBaseVA:
				out = m.buildThermalWarn()
			case va == Z8BattSnapVA:
				out = make([]byte, 0x40)
				out[0] = 1
				binary.LittleEndian.PutUint32(out[0x34:0x38], m.battPct)
				binary.LittleEndian.PutUint32(out[0x38:0x3C], m.battMV)
			case va == Z8BattTempVA:
				out = make([]byte, 4)
				binary.LittleEndian.PutUint32(out, uint32(m.battTempC))
			case va == Z8USBPDTelemVA:
				out = make([]byte, 24)
				binary.LittleEndian.PutUint32(out[0x08:0x0C], m.pdState)
				binary.LittleEndian.PutUint32(out[0x10:0x14], m.pdMV)
				binary.LittleEndian.PutUint32(out[0x14:0x18], m.pdMA)
			case va >= Z8ThermalNTCLUTVA && va < Z8ThermalNTCLUTVA+2048:
				adc := uint16((va - Z8ThermalNTCLUTVA) / 2)
				out = make([]byte, 2)
				binary.LittleEndian.PutUint16(out, uint16(m.lutQ88[adc]))
			default:
				out = make([]byte, ln)
			}
			if uint32(len(out)) > ln {
				out = out[:ln]
			}
			return transport.Result{OK: true, Code: ptp.RCOK, Data: out, Params: []uint32{uint32(len(out)), 0, 0, 0}}, nil
		}
	}
	return transport.Result{OK: false, Code: ptp.RCOperationNotSupported}, nil
}

func TestReadUSBPrioStatusZeroMaint(t *testing.T) {
	m := newMockUSBPrioSession(true)
	b := &cmds.Builder{}

	st, err := ReadUSBPrioStatus(m, b, true)
	if err != nil {
		t.Fatalf("ReadUSBPrioStatus failed: %v", err)
	}
	if m.f001Calls != 0 || m.f002Calls != 0 {
		t.Fatalf("expected zero 0xF001/0xF002 calls with NKNPROBE, got f001=%d f002=%d", m.f001Calls, m.f002Calls)
	}
	if st.Mode != "shooting" || !st.SensorActive {
		t.Fatalf("want mode=shooting sensor_active=true, got mode=%q sensor=%v", st.Mode, st.SensorActive)
	}
	if st.Thermal.Source != "nknprobe-ram" || !st.Thermal.Valid {
		t.Fatalf("want nknprobe-ram valid thermal, got %+v", st.Thermal)
	}
	if st.Thermal.CMOSC != 46.5 || st.Thermal.MainC != 48.0 || st.Thermal.CFXC != 45.5 || st.Thermal.MaxC != 48.0 {
		t.Fatalf("unexpected decoded temps: %+v", st.Thermal)
	}
	if !st.Thermal.PDActive || st.Thermal.PDMV != 9000 || st.Thermal.BatteryPct != 86 {
		t.Fatalf("unexpected battery/PD telemetry: %+v", st.Thermal)
	}
}

func TestReadUSBPrioStatusStockFallback(t *testing.T) {
	m := newMockUSBPrioSession(false)
	b := &cmds.Builder{}

	st, err := ReadUSBPrioStatus(m, b, true)
	if err != nil {
		t.Fatalf("ReadUSBPrioStatus stock fallback failed: %v", err)
	}
	if st.NativePTP {
		t.Fatalf("expected NativePTP=false")
	}
	if st.Thermal.Source != "ptp-0xf271" || !st.Thermal.Valid || st.Thermal.MainC != 48.0 || st.Thermal.CMOSC != 46.5 {
		t.Fatalf("unexpected stock 0xF271 fallback: %+v", st.Thermal)
	}
	if m.f001Calls != 1 || m.f002Calls != 1 {
		t.Fatalf("expected balanced 0xF001/0xF002 (1/1), got %d/%d", m.f001Calls, m.f002Calls)
	}
}

func TestSetUSBPrioTransferAndIdempotence(t *testing.T) {
	m := newMockUSBPrioSession(true)
	m.hostLV = 1
	b := &cmds.Builder{}

	res, err := SetUSBPrioTransfer(m, b, USBPrioOptions{
		VerifyTimeout: time.Second,
		PollInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("SetUSBPrioTransfer failed: %v", err)
	}
	if !res.StoppedHostLV || m.endLVCalls != 1 {
		t.Fatalf("expected 0x9202 EndLiveView before transfer switch, got stopped=%v calls=%d", res.StoppedHostLV, m.endLVCalls)
	}
	if m.f033Calls != 1 || res.After.Mode != "transfer" || res.After.SensorActive {
		t.Fatalf("expected transfer mode with sensor off, got f033=%d after=%+v", m.f033Calls, res.After)
	}

	// Second call must be a zero-write idempotent no-op.
	res2, err := SetUSBPrioTransfer(m, b, USBPrioOptions{VerifyTimeout: time.Second})
	if err != nil {
		t.Fatalf("second SetUSBPrioTransfer failed: %v", err)
	}
	if !res2.AlreadyInMode || m.f033Calls != 1 {
		t.Fatalf("expected idempotent no-op, got already=%v f033=%d", res2.AlreadyInMode, m.f033Calls)
	}
}

func TestSetUSBPrioTransferGateBlocked(t *testing.T) {
	m := newMockUSBPrioSession(true)
	m.uploadGate = 1
	b := &cmds.Builder{}

	if _, err := SetUSBPrioTransfer(m, b, USBPrioOptions{}); err == nil {
		t.Fatalf("expected error when UploadGate != 0")
	}
	if m.f033Calls != 0 {
		t.Fatalf("must not write 0xF033 when UploadGate != 0")
	}
}

func TestSetUSBPrioShootingThermalGateAndWakeup(t *testing.T) {
	m := newMockUSBPrioSession(true)
	m.sysMode = Z8SysModeCoolIdle
	m.appSubState = Z8AppSubTransfer
	m.cmosRaw = int16(60.25 * 16) // above 58.0 C default ceiling
	b := &cmds.Builder{}

	// Must refuse wakeup while hot.
	_, err := SetUSBPrioShooting(m, b, USBPrioOptions{MaxTempC: 58.0})
	if !errors.Is(err, ErrThermalCeiling) {
		t.Fatalf("expected ErrThermalCeiling at 60.25 C, got %v", err)
	}
	if m.f094Mode1 != 0 {
		t.Fatalf("must not issue 0xF094 wake when thermal gate trips")
	}

	// Also refuse wakeup when native warning is active even if temp is low.
	m.cmosRaw = int16(42.0 * 16)
	m.bodyStillWarn = 1
	_, err = SetUSBPrioShooting(m, b, USBPrioOptions{MaxTempC: 58.0})
	if !errors.Is(err, ErrThermalCeiling) {
		t.Fatalf("expected ErrThermalCeiling when BodyStillWarn=1, got %v", err)
	}

	// Clear warning -> wakeup must succeed via 0xF094(1,0).
	m.bodyStillWarn = 0
	res, err := SetUSBPrioShooting(m, b, USBPrioOptions{
		MaxTempC:      58.0,
		VerifyTimeout: time.Second,
		PollInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("SetUSBPrioShooting failed when cool: %v", err)
	}
	if m.f094Mode1 != 1 || res.After.Mode != "shooting" || !res.After.SensorActive {
		t.Fatalf("unexpected shooting wakeup result: f094=%d after=%+v", m.f094Mode1, res.After)
	}

	// Test LV fallback when 0xF094 alone leaves sys_mode=1.
	m.sysMode = Z8SysModeCoolIdle
	m.appSubState = Z8AppSubTransfer
	m.failF094Wake = true
	resFB, err := SetUSBPrioShooting(m, b, USBPrioOptions{
		MaxTempC:              58.0,
		VerifyTimeout:         80 * time.Millisecond,
		PollInterval:          10 * time.Millisecond,
		AllowLiveViewFallback: true,
	})
	if err != nil {
		t.Fatalf("SetUSBPrioShooting LV fallback failed: %v", err)
	}
	if m.startLVCalls != 1 || m.endLVCalls != 1 || resFB.Method != "ptp-0xf094+lv-pulse" {
		t.Fatalf("expected LV pulse fallback, got start=%d end=%d method=%s", m.startLVCalls, m.endLVCalls, resFB.Method)
	}
}

func TestHoldCoolMaintReachesTargetAndClosesMaint(t *testing.T) {
	m := newMockUSBPrioSession(false)
	b := &cmds.Builder{}

	res, err := HoldCoolMaint(context.Background(), m, b, USBPrioHoldOptions{
		TargetTempC:  45.0,
		PollInterval: 5 * time.Millisecond,
		Duration:     500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("HoldCoolMaint failed: %v", err)
	}
	if res.StopReason != "target-temp-reached" {
		t.Fatalf("want stop_reason=target-temp-reached, got %q", res.StopReason)
	}
	if m.f001Calls != 1 || m.f002Calls != 1 || m.maintOpen {
		t.Fatalf("expected clean 0xF001/0xF002 close, got f001=%d f002=%d open=%v", m.f001Calls, m.f002Calls, m.maintOpen)
	}
	if len(res.Samples) < 2 || res.EndMaxC > 45.0 {
		t.Fatalf("expected cooling curve to <=45.0 C, got %+v", res)
	}
}

func TestPreserveTransferPriorityRestoresOnSuccessAndError(t *testing.T) {
	// (a) Started in cool Transfer Priority -> 0xF001/0xF002 errlog wakes sys_mode=2 -> auto-restored to transfer!
	m := newMockUSBPrioSession(true)
	m.sysMode = Z8SysModeCoolIdle
	m.appSubState = Z8AppSubTransfer
	m.wakeOnF002Close = true
	b := &cmds.Builder{}

	var sawWakeDuringMaint bool
	out, err := WithUSBPrioPreserve(m, b, USBPrioPreserveOptions{
		VerifyTimeout: time.Second,
		PollInterval:  5 * time.Millisecond,
	}, func() error {
		if err := transport.ExecWithMaint(m, b, true, func() error {
			res, e := m.Exec(b.ErrorLog("Z8"))
			if e != nil || !DualLayerOK(res) {
				return errors.New("errlog failed")
			}
			return nil
		}); err != nil {
			return err
		}
		// Immediately after 0xF002 close, camera woke to shooting (sys_mode=2).
		sawWakeDuringMaint = (m.sysMode == Z8SysModeShooting)
		return nil
	})
	if err != nil {
		t.Fatalf("WithUSBPrioPreserve(errlog) returned unexpected error: %v", err)
	}
	if !sawWakeDuringMaint {
		t.Fatalf("test setup invariant: expected 0xF002 close to wake sys_mode=2")
	}
	if !out.NativePTP || !out.StartedInCool || !out.RestoreAttempt || !out.Restored || out.RestoreErr != nil {
		t.Fatalf("expected full restore outcome, got %+v", out)
	}
	if out.RestoreMethod != "native-app-0x00200019" {
		t.Fatalf("want restore_method=native-app-0x00200019, got %q", out.RestoreMethod)
	}
	if m.sysMode != Z8SysModeCoolIdle || m.appSubState != Z8AppSubTransfer {
		t.Fatalf("expected camera restored to transfer (sys_mode=1, app_sub=5), got sys_mode=%d app_sub=%d", m.sysMode, m.appSubState)
	}
	if m.f04cCalls != 1 || m.f033Calls != 1 || m.f001Calls != 2 || m.f002Calls != 2 {
		t.Fatalf("unexpected PTP counters: f04c=%d f033=%d f001=%d f002=%d", m.f04cCalls, m.f033Calls, m.f001Calls, m.f002Calls)
	}

	// (a2) Even when wrapped 0xF001/0xF002 command returns an error, defer MUST still restore transfer priority
	// and MUST NOT mask the primary command error.
	m.failF04C = true
	wantErr := errors.New("simulated errlog 0x2002 failure")
	outErr, gotErr := WithUSBPrioPreserve(m, b, USBPrioPreserveOptions{
		VerifyTimeout: time.Second,
		PollInterval:  5 * time.Millisecond,
	}, func() error {
		return transport.ExecWithMaint(m, b, true, func() error {
			_, _ = m.Exec(b.ErrorLog("Z8"))
			return wantErr
		})
	})
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("expected original error %v preserved, got %v", wantErr, gotErr)
	}
	if !outErr.StartedInCool || !outErr.RestoreAttempt || !outErr.Restored || outErr.RestoreErr != nil {
		t.Fatalf("expected restore even after error, got %+v", outErr)
	}
	if m.sysMode != Z8SysModeCoolIdle || m.appSubState != Z8AppSubTransfer {
		t.Fatalf("expected camera restored to transfer after error, got sys_mode=%d app_sub=%d", m.sysMode, m.appSubState)
	}
	if m.f033Calls != 2 {
		t.Fatalf("expected second 0xF033 transfer restore, got %d", m.f033Calls)
	}

	// (a3) Calling returned restore() twice directly must be idempotent (only 1 restore).
	m.failF04C = false
	restore, directOut := PreserveTransferPriority(m, b, USBPrioPreserveOptions{
		VerifyTimeout: time.Second,
		PollInterval:  5 * time.Millisecond,
	})
	_ = transport.ExecWithMaint(m, b, true, func() error {
		_, e := m.Exec(b.MemRead(0xf04a, 0x38, 0, 0))
		return e
	})
	restore()
	restore()
	if !directOut.Restored || m.f033Calls != 3 || m.f04aCalls != 1 {
		t.Fatalf("expected idempotent double restore (f033=3, f04a=1), got out=%+v f033=%d f04a=%d", directOut, m.f033Calls, m.f04aCalls)
	}
}

func TestPreserveTransferPriorityStaysShootingWhenStartedShooting(t *testing.T) {
	// (b) Started in shooting mode -> stays in shooting mode, zero 0xF033 writes.
	m := newMockUSBPrioSession(true)
	m.sysMode = Z8SysModeShooting
	m.appSubState = Z8AppSubLiveView
	m.wakeOnF002Close = true
	b := &cmds.Builder{}

	out, err := WithUSBPrioPreserve(m, b, USBPrioPreserveOptions{
		VerifyTimeout: time.Second,
		PollInterval:  5 * time.Millisecond,
	}, func() error {
		return transport.ExecWithMaint(m, b, true, func() error {
			res, e := m.Exec(b.MemRead(0xf04a, 0x38, 0, 0))
			if e != nil || !DualLayerOK(res) {
				return errors.New("assertlog failed")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("WithUSBPrioPreserve(shooting) failed: %v", err)
	}
	if !out.NativePTP || out.StartedInCool || out.InitialMode != "shooting" || out.RestoreAttempt || out.Restored {
		t.Fatalf("unexpected outcome for shooting start: %+v", out)
	}
	if m.sysMode != Z8SysModeShooting || m.f033Calls != 0 || m.f001Calls != 1 || m.f002Calls != 1 {
		t.Fatalf("camera must remain in shooting with zero 0xF033 calls: sys=%d f033=%d f001=%d f002=%d",
			m.sysMode, m.f033Calls, m.f001Calls, m.f002Calls)
	}
}

func TestPreserveTransferPriorityKeepAwakeOptOut(t *testing.T) {
	// (c) --keep-awake skips both status probe and transfer restore completely.
	m := newMockUSBPrioSession(true)
	m.sysMode = Z8SysModeCoolIdle
	m.appSubState = Z8AppSubTransfer
	m.wakeOnF002Close = true
	b := &cmds.Builder{}

	out, err := WithUSBPrioPreserve(m, b, USBPrioPreserveOptions{
		KeepAwake: true,
	}, func() error {
		return transport.ExecWithMaint(m, b, true, func() error {
			_, e := m.Exec(b.ErrorLog("Z8"))
			return e
		})
	})
	if err != nil {
		t.Fatalf("WithUSBPrioPreserve(KeepAwake) failed: %v", err)
	}
	if !out.Skipped || out.StartedInCool || out.RestoreAttempt || out.Restored {
		t.Fatalf("expected skipped outcome under KeepAwake, got %+v", out)
	}
	if m.nknInfoCalls != 0 || m.f033Calls != 0 || m.sysMode != Z8SysModeShooting {
		t.Fatalf("KeepAwake must skip NKNPROBE probe & 0xF033 restore: nknInfo=%d f033=%d sys=%d",
			m.nknInfoCalls, m.f033Calls, m.sysMode)
	}
}

func TestPreserveTransferPriorityStockBodyNoOpAndSensorOffIgnored(t *testing.T) {
	// (d) Stock retail camera without NKNPROBE -> safe no-op, zero extra 0xF001 calls.
	m := newMockUSBPrioSession(false)
	b := &cmds.Builder{}

	out, err := WithUSBPrioPreserve(m, b, USBPrioPreserveOptions{}, func() error {
		return transport.ExecWithMaint(m, b, true, func() error {
			_, e := m.Exec(b.ErrorLog("Z8"))
			return e
		})
	})
	if err != nil {
		t.Fatalf("WithUSBPrioPreserve(stock) failed: %v", err)
	}
	if out.NativePTP || out.StartedInCool || out.RestoreAttempt || out.Restored {
		t.Fatalf("stock camera must be a clean no-op, got %+v", out)
	}
	if m.f001Calls != 1 || m.f002Calls != 1 || m.f033Calls != 0 || m.f271Calls != 0 {
		t.Fatalf("stock camera must incur zero extra 0xF001/0xF033/0xF271 calls: f001=%d f002=%d f033=%d f271=%d",
			m.f001Calls, m.f002Calls, m.f033Calls, m.f271Calls)
	}

	// (e) Playback/sensor-off (sys_mode=1, app_sub != 5) is NOT "transfer" -> do not hijack into Transfer Priority.
	m2 := newMockUSBPrioSession(true)
	m2.sysMode = Z8SysModeCoolIdle
	m2.appSubState = 0 // "sensor-off", not Z8AppSubTransfer(5)
	m2.wakeOnF002Close = true
	out2, err2 := WithUSBPrioPreserve(m2, b, USBPrioPreserveOptions{}, func() error {
		return transport.ExecWithMaint(m2, b, true, func() error { return nil })
	})
	if err2 != nil || out2.InitialMode != "sensor-off" || out2.StartedInCool || out2.RestoreAttempt || m2.f033Calls != 0 {
		t.Fatalf("sensor-off must not trigger transfer restore: out=%+v err=%v f033=%d", out2, err2, m2.f033Calls)
	}
}

func TestPreserveTransferPriorityGateBlockedDoesNotMaskPrimaryError(t *testing.T) {
	m := newMockUSBPrioSession(true)
	m.sysMode = Z8SysModeCoolIdle
	m.appSubState = Z8AppSubTransfer
	m.wakeOnF002Close = true
	b := &cmds.Builder{}

	primaryErr := errors.New("primary diag failed")
	out, err := WithUSBPrioPreserve(m, b, USBPrioPreserveOptions{
		VerifyTimeout: 50 * time.Millisecond,
		PollInterval:  5 * time.Millisecond,
	}, func() error {
		// Simulate camera entering a GUI menu gate before exit.
		_ = transport.ExecWithMaint(m, b, true, func() error { return nil })
		m.uploadGate = 1
		return primaryErr
	})
	if !errors.Is(err, primaryErr) {
		t.Fatalf("expected primaryErr preserved, got %v", err)
	}
	if !out.RestoreAttempt || out.Restored || out.RestoreErr == nil || m.f033Calls != 0 {
		t.Fatalf("expected restore warning without 0xF033 write when gate!=0, got out=%+v f033=%d", out, m.f033Calls)
	}
}
