// SPDX-License-Identifier: Apache-2.0
// Decoders and helpers for discovered Nikon Z8 v3.12 PTP and service commands:
// 0xF003 (all 9 version slots), 0xF050..0xF052 (battery charge history),
// 0xF068/0xF069 (service RAW buffer), 0x9428 (1024B LiveView Ex v2.1 header),
// 0x941C (GetEventEx 36-event catalog), 0x9439 (GetVendorCodesEx),
// 0x9455..0x9457 (MC-N10 virtual S1/S2/REC/dial grip), and 0x0001D005/0001D006.
package z8

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"
	"strings"
	"unicode/utf16"
)

// VersionSlot describes one valid Z8 v3.12 0xF003 record selector.
type VersionSlot struct {
	ID   uint32
	Name string
	Desc string
}

// AllVersionSlots lists all 9 valid 0xF003 selectors on Z8 v3.12 (7, 10, 11 return r1=0x201D).
var AllVersionSlots = []VersionSlot{
	{ID: 1, Name: "Model", Desc: "Camera Model String (Z 8)"},
	{ID: 2, Name: "MPU_Sub", Desc: "EX2070 MPU Sub-Version (KV 0x4605)"},
	{ID: 3, Name: "Linux_Sub", Desc: "Core-3 Linux Network Sub-Version (KV 0x4606)"},
	{ID: 4, Name: "Main_C_FW", Desc: "Main Camera Firmware C / sec2 (KV 0x4600)"},
	{ID: 5, Name: "MPU_FW", Desc: "EX2070 System MPU Firmware (KV 0x4601)"},
	{ID: 6, Name: "BootLoader", Desc: "LOADER Boot Firmware (KV 0x4602)"},
	{ID: 8, Name: "GNSS_Sub", Desc: "GNSS / Sub-Accessory Version (KV 0x4604)"},
	{ID: 9, Name: "VR_IBIS", Desc: "VR / IBIS Sub-Controller Version (KV 0x4603)"},
	{ID: 12, Name: "Distortion_LD", Desc: "Distortion Control Data LD (KV 0x4701)"},
}

// LiveViewBox is one 8B AF or Subject-Detection rectangle from 0x9428 (+0x030..+0x32F).
type LiveViewBox struct {
	Index   int    `json:"index"`
	Width   uint16 `json:"width"`
	Height  uint16 `json:"height"`
	CenterX uint16 `json:"center_x"`
	CenterY uint16 `json:"center_y"`
}

// LiveViewExHeader decodes the fixed 1,024-byte (0x400) header of 0x9428 GetLiveViewImageEx v2.1.
// All multi-byte fields are Big-Endian EXCEPT +0x338 timecode bytes, +0x340 overlay flags (uint32_le!),
// and +0x356 405-bit LSB PDAF grid bitmap.
type LiveViewExHeader struct {
	MajorVersion       uint16        `json:"major_version"`
	MinorVersion       uint16        `json:"minor_version"`
	HeaderSize         uint32        `json:"header_size"`
	JPEGSize           uint32        `json:"jpeg_size"`
	WholeDisplayWidth  uint16        `json:"whole_display_width"`
	WholeDisplayHeight uint16        `json:"whole_display_height"`
	DispAreaWidth      uint16        `json:"disp_area_width"`
	DispAreaHeight     uint16        `json:"disp_area_height"`
	DispCenterX        uint16        `json:"disp_center_x"`
	DispCenterY        uint16        `json:"disp_center_y"`
	JPEGWidth          uint16        `json:"jpeg_width"`
	JPEGHeight         uint16        `json:"jpeg_height"`
	LVImageSizeCode    uint8         `json:"lv_image_size_code"`
	AFEnabled          uint8         `json:"af_enabled"`
	FocusDriving       uint8         `json:"focus_driving"`
	FocusJudgement     uint8         `json:"focus_judgement"`
	AFDisplayType      uint8         `json:"af_display_type"`
	BoxCount           uint8         `json:"box_count"`
	SubjectStartIdx    uint8         `json:"subject_start_idx"`
	EyeSubtargetFlag   uint8         `json:"eye_subtarget_flag"`
	Boxes              []LiveViewBox `json:"boxes,omitempty"`
	MovieRemSec        uint32        `json:"movie_rem_sec"`
	MovieElapsedSec    uint32        `json:"movie_elapsed_sec"`
	Timecode           string        `json:"timecode"`
	MovieRecState      uint8         `json:"movie_rec_state"`
	HDMIRecState       uint8         `json:"hdmi_rec_state"`
	PeakingLevel       uint8         `json:"peaking_level"`
	OverlayFlagsLE     uint32        `json:"overlay_flags_le"`
	CountdownSec       uint16        `json:"countdown_sec"`
	TrackingState      uint8         `json:"tracking_state"`
	Rotation           uint8         `json:"rotation"`
	RollDeg            float64       `json:"roll_deg"`
	PitchDeg           float64       `json:"pitch_deg"`
	PortraitPitchDeg   float64       `json:"portrait_pitch_deg"`
	ZebraActive        uint8         `json:"zebra_active"`
	ThermalWarning     uint8         `json:"thermal_warning"`
	ActivePDAFPoints   int           `json:"active_pdaf_points"`
	JPEGPayloadBytes   int           `json:"jpeg_payload_bytes"`
}

// DecodeLiveViewExHeader parses a 0x9428 GetLiveViewImageEx response payload.
func DecodeLiveViewExHeader(data []byte) (LiveViewExHeader, []byte, error) {
	if len(data) < 0x400 {
		return LiveViewExHeader{}, nil, fmt.Errorf("0x9428 payload too short (%dB < 1024B)", len(data))
	}
	u16be := func(off int) uint16 { return binary.BigEndian.Uint16(data[off : off+2]) }
	u32be := func(off int) uint32 { return binary.BigEndian.Uint32(data[off : off+4]) }
	angleDeg := func(off int) float64 {
		raw := u32be(off)
		if raw == 0xffffffff {
			return math.NaN()
		}
		return float64(int32(raw)) / 65536.0
	}

	h := LiveViewExHeader{
		MajorVersion:       u16be(0x000),
		MinorVersion:       u16be(0x002),
		HeaderSize:         u32be(0x008),
		JPEGSize:           u32be(0x00c),
		WholeDisplayWidth:  u16be(0x010),
		WholeDisplayHeight: u16be(0x012),
		DispAreaWidth:      u16be(0x014),
		DispAreaHeight:     u16be(0x016),
		DispCenterX:        u16be(0x018),
		DispCenterY:        u16be(0x01a),
		JPEGWidth:          u16be(0x01c),
		JPEGHeight:         u16be(0x01e),
		LVImageSizeCode:    data[0x020],
		AFEnabled:          data[0x028],
		FocusDriving:       data[0x029],
		FocusJudgement:     data[0x02a],
		AFDisplayType:      data[0x02b],
		BoxCount:           data[0x02c],
		SubjectStartIdx:    data[0x02d],
		EyeSubtargetFlag:   data[0x02e],
		MovieRemSec:        u32be(0x330),
		MovieElapsedSec:    u32be(0x334),
		Timecode:           fmt.Sprintf("%02d:%02d:%02d:%02d", data[0x338], data[0x339], data[0x33a], data[0x33b]),
		MovieRecState:      data[0x33c],
		HDMIRecState:       data[0x33d],
		PeakingLevel:       data[0x33f],
		OverlayFlagsLE:     binary.LittleEndian.Uint32(data[0x340:0x344]), // Little-Endian (0x407ed64c without rev)
		CountdownSec:       u16be(0x344),
		TrackingState:      data[0x346],
		Rotation:           data[0x347],
		RollDeg:            angleDeg(0x348),
		PitchDeg:           angleDeg(0x34c),
		PortraitPitchDeg:   angleDeg(0x350),
		ZebraActive:        data[0x354],
		ThermalWarning:     data[0x355],
	}

	nBoxes := int(h.BoxCount)
	if nBoxes > 96 {
		nBoxes = 96
	}
	for i := 0; i < nBoxes; i++ {
		off := 0x030 + i*8
		h.Boxes = append(h.Boxes, LiveViewBox{
			Index:   i,
			Width:   u16be(off),
			Height:  u16be(off + 2),
			CenterX: u16be(off + 4),
			CenterY: u16be(off + 6),
		})
	}
	// Count active bits across the 405-bit LSB PDAF grid bitmap (+0x356..+0x389).
	for i := 0; i < 51; i++ {
		if i < 50 {
			h.ActivePDAFPoints += bits.OnesCount8(data[0x356+i])
		} else {
			h.ActivePDAFPoints += bits.OnesCount8(data[0x356+i] & 0x1f)
		}
	}

	var jpeg []byte
	if int(h.HeaderSize) >= 0x400 && int(h.HeaderSize) <= len(data) {
		jpeg = data[h.HeaderSize:]
		if h.JPEGSize > 0 && int(h.JPEGSize) <= len(jpeg) {
			jpeg = jpeg[:h.JPEGSize]
		}
	} else {
		jpeg = data[0x400:]
	}
	h.JPEGPayloadBytes = len(jpeg)
	return h, jpeg, nil
}

// PTPEventEx represents one decoded event from 0x941C GetEventEx.
type PTPEventEx struct {
	Code   uint16   `json:"code"`
	Name   string   `json:"name"`
	Params []uint32 `json:"params"`
}

// KnownEventNames maps Z8 v3.12's 36 cataloged PTP/Nikon event codes.
var KnownEventNames = map[uint16]string{
	0x4001: "CancelTransaction",
	0x4002: "ObjectAdded",
	0x4003: "ObjectRemoved",
	0x4004: "StoreAdded",
	0x4005: "StoreRemoved",
	0x4006: "DevicePropChanged",
	0x4007: "ObjectInfoChanged",
	0x4008: "DeviceInfoChanged",
	0x4009: "RequestObjectTransfer",
	0x400A: "StoreFull",
	0x400C: "StorageInfoChanged",
	0x400D: "CaptureComplete",
	0xC101: "ObjectAddedInSdram",
	0xC102: "CaptureCompleteRecInSdram",
	0xC105: "PreviewImageAdded",
	0xC108: "RecordInterruptedError",
	0xC10A: "MovieRecordStarted",
	0xC10B: "MovieRecordInterrupted",
	0xC10C: "StartMovieRecInCardAck",
	0xC10D: "MovieRecordComplete",
	0xC10E: "ExternalRecControlChanged",
	0xC10F: "FocusOrPixelShiftComplete",
	0xC120: "ExtendedDevicePropChanged",
	0xC121: "ExtendedMenuBankChanged",
	0xC122: "LensOrAccessoryStateChanged",
	0xC123: "StorageSlotStateChanged",
	0xC127: "AutomatedCaptureProgress",
	0xC700: "SmartDeviceNotification",
}

// DecodeEventsEx parses a 0x941C GetEventEx payload:
// u32 count; repeated { u16 event_code; u16 num_params; u32 params[num_params]; }.
func DecodeEventsEx(data []byte) ([]PTPEventEx, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("0x941c payload too short (%dB)", len(data))
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	off := 4
	out := make([]PTPEventEx, 0, count)
	for i := 0; i < count && off+4 <= len(data); i++ {
		code := binary.LittleEndian.Uint16(data[off : off+2])
		np := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+np*4 > len(data) {
			break
		}
		params := make([]uint32, np)
		for j := 0; j < np; j++ {
			params[j] = binary.LittleEndian.Uint32(data[off+j*4 : off+(j+1)*4])
		}
		off += np * 4
		name := KnownEventNames[code]
		if name == "" {
			name = fmt.Sprintf("Event_0x%04X", code)
		}
		out = append(out, PTPEventEx{Code: code, Name: name, Params: params})
	}
	return out, nil
}

// DecodeVendorCodesEx parses a 0x9439(p1=9|13) 32-bit PTP array: u32 count + count*u32.
func DecodeVendorCodesEx(data []byte) ([]uint32, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("0x9439 payload too short (%dB)", len(data))
	}
	count := int(binary.LittleEndian.Uint32(data[0:4]))
	if 4+count*4 > len(data) {
		count = (len(data) - 4) / 4
	}
	out := make([]uint32, count)
	for i := 0; i < count; i++ {
		out[i] = binary.LittleEndian.Uint32(data[4+i*4 : 8+i*4])
	}
	return out, nil
}

// RawBufHeader decodes the 24-byte descriptor returned by 0xF068.
type RawBufHeader struct {
	Format     uint32 `json:"format"`
	Pitch      uint32 `json:"pitch"`
	Width      uint32 `json:"width"`
	Height     uint32 `json:"height"`
	HeaderLen  uint32 `json:"header_len"`
	PayloadLen uint32 `json:"payload_len"`
}

// DecodeRawBufHeader parses a 24B 0xF068 service RAW buffer header.
func DecodeRawBufHeader(data []byte) (RawBufHeader, error) {
	if len(data) < 24 {
		return RawBufHeader{}, fmt.Errorf("0xf068 header too short (%dB < 24B)", len(data))
	}
	return RawBufHeader{
		Format:     binary.LittleEndian.Uint32(data[0:4]),
		Pitch:      binary.LittleEndian.Uint32(data[4:8]),
		Width:      binary.LittleEndian.Uint32(data[8:12]),
		Height:     binary.LittleEndian.Uint32(data[12:16]),
		HeaderLen:  binary.LittleEndian.Uint32(data[16:20]),
		PayloadLen: binary.LittleEndian.Uint32(data[20:24]),
	}, nil
}

// DecodeUTF16BestEffort extracts printable UTF-16LE text (used by 0xF052 smart battery record).
func DecodeUTF16BestEffort(data []byte) string {
	var units []uint16
	for i := 0; i+1 < len(data); i += 2 {
		u := binary.LittleEndian.Uint16(data[i : i+2])
		if u == 0 {
			continue
		}
		if u >= 0x20 && u < 0x7f {
			units = append(units, u)
		}
	}
	return strings.TrimSpace(string(utf16.Decode(units)))
}

// SubjectDetectionName returns the verified Z8 v3.12 subject-detection enum name
// for DeviceProp 0x0001D005 (Still) and 0x0001D006 (Movie).
func SubjectDetectionName(v uint8) string {
	switch v {
	case 0:
		return "Off"
	case 1:
		return "Auto"
	case 2:
		return "People"
	case 3:
		return "Animal"
	case 4:
		return "Vehicle"
	case 5:
		return "Birds"
	case 6:
		return "Airplanes"
	default:
		return fmt.Sprintf("Unknown(%d)", v)
	}
}

// SubcodeEntry describes one entry of Z8 v3.12's 0x440ec590 factory subcode catalog.
type SubcodeEntry struct {
	Subcode  uint16 `json:"subcode"`
	WireOp   uint16 `json:"wire_op"`
	Category string `json:"category"`
	Params   string `json:"params"`
	Summary  string `json:"summary"`
}
