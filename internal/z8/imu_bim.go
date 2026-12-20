// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Clean-room Nikon Z 8 (v3.12) 6-Axis Burst IMU Binary Sidecar ("CBIM" v1 /
// <DRV>:\NKNGYRO\<STEM>.BIM) parser, encoder, gravity/horizon estimator, and
// lossless Gyroflow v1.3 .GCSV converter matching firmware/nknmod/
// {ext_cevaburst_imu.h, ext_cevaburst_imu.c, mod_gyro.c} byte-for-byte.
package z8

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"sort"
	"strings"
)

// Frozen "CBIM" v1 wire constants matching firmware/nknmod/ext_cevaburst_imu.h.
const (
	CBIMMagic          uint32 = 0x4D494243 // "CBIM" LE
	CBIMVersion        uint16 = 1
	CBIMHdrBytes              = 64
	CBIMHdrCRCLen             = 60 // raw[0x00..0x3B]
	CBIMFrameMetaSize         = 16
	CBIMSample16Size          = 16
	CBIMSample24Size          = 24
	CBIMMaxFrames             = 16
	CBIMMaxSamples            = 2048
	CBIMMaxPacketSize         = 65536 // 64 KiB DMA bounce ceiling

	CBIMDefaultPitchNm uint32 = 4350 // FX IMX609 4.35 um pixel pitch
	CBIMPitchMinNm     uint32 = 500
	CBIMPitchMaxNm     uint32 = 50000
	CBIMFocalMin10x    uint32 = 50    // 5.0 mm
	CBIMFocalMax10x    uint32 = 20000 // 2000.0 mm

	CBIMRateDtMinUs uint64 = 2000   // GYRO_DT_MIN_US (500 Hz max for GCSV rate conversion)
	CBIMRateDtMaxUs uint64 = 200000 // GYRO_DT_MAX_US (5 Hz min)

	// Header flags (cbrs_imu_hdr_t.flags).
	CBIMFlagIBISComp    uint32 = 1 << 0 // Gyro deltas already IBIS-compensated
	CBIMFlagHasIBISRaw  uint32 = 1 << 1 // Raw ibis_x/y/roll populated in 24 B samples (incompatible with Compact16B)
	CBIMFlagHasAccel    uint32 = 1 << 2 // ax_q14/ay_q14/az_q14 populated
	CBIMFlagDisableIBIS uint32 = 1 << 3 // Suppress IBIS subtraction even if HasIBISRaw set
	CBIMFlagRawPre      uint32 = 1 << 4 // Burst captured via CH RAW-PRE or Stock d3 HSFC
	CBIMFlagCompact16B  uint32 = 1 << 5 // Compact 16 B/sample layout (omits zero IBIS & flags)

	// Frame metadata flags (cbrs_imu_frame_meta_t.flags).
	CBIMFrameFlagValid      uint32 = 1 << 0
	CBIMFrameFlagPrerelease uint32 = 1 << 1
	CBIMFrameFlagAEBkt      uint32 = 1 << 2

	// Axis configuration presets & sign bits (cbrs_imu_hdr_t.axis_cfg).
	CBIMAccelMapMask   uint32 = 0x0000000F
	CBIMAccelMapCamYUp uint32 = 0 // Canonical optical: right=+ax, up=+ay, fwd=+az
	CBIMAccelMapZUp    uint32 = 1 // Z-up IMU frame:    right=+ay, up=+az, fwd=+ax
	CBIMAccelMapZ8PCB  uint32 = 2 // Z 8 IIM-42351 PCB: right=+ay, up=-ax, fwd=+az
	CBIMAccelMapMax    uint32 = 2

	CBIMAxisNegDX    uint32 = 1 << 8
	CBIMAxisNegDY    uint32 = 1 << 9
	CBIMAxisNegDRoll uint32 = 1 << 10

	cbimBodyRateMul  int64 = 213052887 // pi * 1e11 / 1474560 (exact match with mod_gyro_compute_rate)
	cbimIBISRateMul  int64 = 62500000  // 1e9 / 16 (exact match with mod_gyro_compute_rate)
	cbimQ14One             = 16384.0
	cbimMinWinHalfUs       = uint64(10000)
)

// IsCBIM reports whether raw starts with the little-endian "CBIM" magic header.
func IsCBIM(raw []byte) bool {
	return len(raw) >= 4 && binary.LittleEndian.Uint32(raw[0:4]) == CBIMMagic
}

// CBIMHeader mirrors the 64-byte cbrs_imu_hdr_t struct in ext_cevaburst_imu.h.
type CBIMHeader struct {
	Magic         uint32 `json:"magic"`
	Version       uint16 `json:"version"`
	HdrBytes      uint16 `json:"hdr_bytes"`
	Flags         uint32 `json:"flags"`
	FirstFID      uint32 `json:"first_fid"`
	FrameCount    uint16 `json:"frame_count"`
	SampleCount   uint16 `json:"sample_count"`
	Focal10x      uint32 `json:"focal_10x"`
	SensorPitchNm uint32 `json:"sensor_pitch_nm"`
	ReadoutUs     uint32 `json:"readout_us"`
	ImgW          uint16 `json:"img_w"`
	ImgH          uint16 `json:"img_h"`
	AxisCfg       uint32 `json:"axis_cfg"`
	TBaseUs       uint64 `json:"t_base_us"`
	PayloadBytes  uint32 `json:"payload_bytes"`
	Reserved      uint32 `json:"reserved,omitempty"`
	PayloadCRC32  uint32 `json:"payload_crc32"`
	HeaderCRC32   uint32 `json:"header_crc32"`
}

// CBIMFrameMeta mirrors the 16-byte cbrs_imu_frame_meta_t struct.
type CBIMFrameMeta struct {
	FID        uint32 `json:"fid"`
	TStartUs   uint32 `json:"t_start_us"`
	ExposureUs uint32 `json:"exposure_us"`
	Flags      uint32 `json:"flags"`
}

// CBIMSample is the unified in-memory representation of a 16 B compact or 24 B
// full 6-axis IMU sample record (cbrs_imu_sample16_t / cbrs_imu_sample_t).
type CBIMSample struct {
	TRelUs   uint32 `json:"t_rel_us"`
	DYaw     int16  `json:"dyaw"`
	DPitch   int16  `json:"dpitch"`
	DRoll    int16  `json:"droll"`
	IBISX    int16  `json:"ibis_x,omitempty"`
	IBISY    int16  `json:"ibis_y,omitempty"`
	IBISRoll int16  `json:"ibis_roll,omitempty"`
	AxQ14    int16  `json:"ax_q14"`
	AyQ14    int16  `json:"ay_q14"`
	AzQ14    int16  `json:"az_q14"`
	Flags    uint16 `json:"flags,omitempty"`
}

// CBIMPacket holds a strictly validated CBIM v1 burst IMU sidecar.
type CBIMPacket struct {
	Header        CBIMHeader      `json:"header"`
	Frames        []CBIMFrameMeta `json:"frames"`
	Samples       []CBIMSample    `json:"samples"`
	EffectiveNm   uint32          `json:"effective_pitch_nm"`
	SampleStride  int             `json:"sample_stride"`
	TotalBytes    int             `json:"total_bytes"`
	FileSize      int             `json:"file_size"`
	TrailingBytes int             `json:"trailing_bytes,omitempty"`
}

// IsCompact16B reports whether the packet uses the 16 B compact sample layout.
func (p *CBIMPacket) IsCompact16B() bool {
	return p != nil && (p.Header.Flags&CBIMFlagCompact16B) != 0
}

// HasIBISRaw reports whether raw 24 B IBIS telemetry is present.
func (p *CBIMPacket) HasIBISRaw() bool {
	return p != nil && (p.Header.Flags&CBIMFlagHasIBISRaw) != 0 && !p.IsCompact16B()
}

// FormatCBIMFlags returns symbolic names for all set CBRS_IMU_F_* bits.
func FormatCBIMFlags(flags uint32) []string {
	bits := []struct {
		bit  uint32
		name string
	}{
		{CBIMFlagIBISComp, "IBIS_COMP"},
		{CBIMFlagHasIBISRaw, "HAS_IBIS_RAW"},
		{CBIMFlagHasAccel, "HAS_ACCEL"},
		{CBIMFlagDisableIBIS, "DISABLE_IBIS"},
		{CBIMFlagRawPre, "RAWPRE"},
		{CBIMFlagCompact16B, "COMPACT_16B"},
	}
	var out []string
	for _, b := range bits {
		if flags&b.bit != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

// CBIMAccelMapName returns the human-readable name for axis_cfg bits [3:0].
func CBIMAccelMapName(axisCfg uint32) string {
	switch axisCfg & CBIMAccelMapMask {
	case CBIMAccelMapCamYUp:
		return "CAM_YUP"
	case CBIMAccelMapZUp:
		return "ZUP"
	case CBIMAccelMapZ8PCB:
		return "Z8_PCB"
	default:
		return fmt.Sprintf("unknown(%d)", axisCfg&CBIMAccelMapMask)
	}
}

// ParseCBIM strictly parses and verifies a "CBIM" v1 burst IMU binary sidecar.
// Header CRC-32 ([0x00..0x3C)) is verified before reading any payload bytes,
// contradicting COMPACT_16B|HAS_IBIS_RAW is rejected, payload CRC-32 is verified,
// and sample timestamps must be strictly monotonically increasing.
func ParseCBIM(raw []byte) (*CBIMPacket, error) {
	if len(raw) < CBIMHdrBytes {
		return nil, fmt.Errorf("CBIM truncated: %d B < %d B header", len(raw), CBIMHdrBytes)
	}
	le := binary.LittleEndian
	hdr := CBIMHeader{
		Magic:         le.Uint32(raw[0x00:0x04]),
		Version:       le.Uint16(raw[0x04:0x06]),
		HdrBytes:      le.Uint16(raw[0x06:0x08]),
		Flags:         le.Uint32(raw[0x08:0x0C]),
		FirstFID:      le.Uint32(raw[0x0C:0x10]),
		FrameCount:    le.Uint16(raw[0x10:0x12]),
		SampleCount:   le.Uint16(raw[0x12:0x14]),
		Focal10x:      le.Uint32(raw[0x14:0x18]),
		SensorPitchNm: le.Uint32(raw[0x18:0x1C]),
		ReadoutUs:     le.Uint32(raw[0x1C:0x20]),
		ImgW:          le.Uint16(raw[0x20:0x22]),
		ImgH:          le.Uint16(raw[0x22:0x24]),
		AxisCfg:       le.Uint32(raw[0x24:0x28]),
		TBaseUs:       le.Uint64(raw[0x28:0x30]),
		PayloadBytes:  le.Uint32(raw[0x30:0x34]),
		Reserved:      le.Uint32(raw[0x34:0x38]),
		PayloadCRC32:  le.Uint32(raw[0x38:0x3C]),
		HeaderCRC32:   le.Uint32(raw[0x3C:0x40]),
	}
	if hdr.Magic != CBIMMagic {
		return nil, fmt.Errorf("CBIM bad magic 0x%08x (want 0x%08x \"CBIM\")", hdr.Magic, CBIMMagic)
	}
	if hdr.Version != CBIMVersion || hdr.HdrBytes != CBIMHdrBytes {
		return nil, fmt.Errorf("CBIM unsupported version=%d hdr_bytes=%d (want v%d / %d B)",
			hdr.Version, hdr.HdrBytes, CBIMVersion, CBIMHdrBytes)
	}

	// Verify header CRC-32 BEFORE touching payload.
	gotHdrCRC := crc32.ChecksumIEEE(raw[:CBIMHdrCRCLen])
	if gotHdrCRC != hdr.HeaderCRC32 {
		return nil, fmt.Errorf("CBIM header IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x",
			gotHdrCRC, hdr.HeaderCRC32)
	}

	if hdr.FrameCount == 0 || hdr.FrameCount > CBIMMaxFrames {
		return nil, fmt.Errorf("CBIM invalid frame_count %d (want 1..%d)", hdr.FrameCount, CBIMMaxFrames)
	}
	if hdr.SampleCount < 2 || hdr.SampleCount > CBIMMaxSamples {
		return nil, fmt.Errorf("CBIM invalid sample_count %d (want 2..%d)", hdr.SampleCount, CBIMMaxSamples)
	}
	if (hdr.AxisCfg & CBIMAccelMapMask) > CBIMAccelMapMax {
		return nil, fmt.Errorf("CBIM invalid axis_cfg accel_map %d (want 0..%d)",
			hdr.AxisCfg&CBIMAccelMapMask, CBIMAccelMapMax)
	}
	pitchNm := hdr.SensorPitchNm
	if pitchNm == 0 {
		pitchNm = CBIMDefaultPitchNm
	}
	if pitchNm < CBIMPitchMinNm || pitchNm > CBIMPitchMaxNm {
		return nil, fmt.Errorf("CBIM invalid sensor_pitch_nm %d (want %d..%d)", pitchNm, CBIMPitchMinNm, CBIMPitchMaxNm)
	}

	isCompact := (hdr.Flags & CBIMFlagCompact16B) != 0
	if isCompact && (hdr.Flags&CBIMFlagHasIBISRaw) != 0 {
		return nil, fmt.Errorf("CBIM contradicting flags: COMPACT_16B | HAS_IBIS_RAW (0x%08x)", hdr.Flags)
	}

	stride := CBIMSample24Size
	if isCompact {
		stride = CBIMSample16Size
	}
	framesBytes := int(hdr.FrameCount) * CBIMFrameMetaSize
	samplesBytes := int(hdr.SampleCount) * stride
	expectPay := uint32(framesBytes + samplesBytes)
	if hdr.PayloadBytes != expectPay {
		return nil, fmt.Errorf("CBIM payload_bytes %d != expected %d (%d*16 + %d*%d)",
			hdr.PayloadBytes, expectPay, hdr.FrameCount, hdr.SampleCount, stride)
	}
	totalBytes := CBIMHdrBytes + int(expectPay)
	if totalBytes > CBIMMaxPacketSize {
		return nil, fmt.Errorf("CBIM total size %d B exceeds 64 KiB DMA bounce cap (%d B)", totalBytes, CBIMMaxPacketSize)
	}
	if len(raw) < totalBytes {
		return nil, fmt.Errorf("CBIM payload truncated: %d B < %d B", len(raw), totalBytes)
	}

	paySlice := raw[CBIMHdrBytes:totalBytes]
	gotPayCRC := crc32.ChecksumIEEE(paySlice)
	if gotPayCRC != hdr.PayloadCRC32 {
		return nil, fmt.Errorf("CBIM payload IEEE CRC-32 mismatch: computed 0x%08x != stored 0x%08x",
			gotPayCRC, hdr.PayloadCRC32)
	}

	frames := make([]CBIMFrameMeta, int(hdr.FrameCount))
	for i := range frames {
		off := i * CBIMFrameMetaSize
		frames[i] = CBIMFrameMeta{
			FID:        le.Uint32(paySlice[off+0x00 : off+0x04]),
			TStartUs:   le.Uint32(paySlice[off+0x04 : off+0x08]),
			ExposureUs: le.Uint32(paySlice[off+0x08 : off+0x0C]),
			Flags:      le.Uint32(paySlice[off+0x0C : off+0x10]),
		}
	}

	samples := make([]CBIMSample, int(hdr.SampleCount))
	sBase := framesBytes
	for i := range samples {
		off := sBase + i*stride
		if isCompact {
			samples[i] = CBIMSample{
				TRelUs: le.Uint32(paySlice[off+0x00 : off+0x04]),
				DYaw:   int16(le.Uint16(paySlice[off+0x04 : off+0x06])),
				DPitch: int16(le.Uint16(paySlice[off+0x06 : off+0x08])),
				DRoll:  int16(le.Uint16(paySlice[off+0x08 : off+0x0A])),
				AxQ14:  int16(le.Uint16(paySlice[off+0x0A : off+0x0C])),
				AyQ14:  int16(le.Uint16(paySlice[off+0x0C : off+0x0E])),
				AzQ14:  int16(le.Uint16(paySlice[off+0x0E : off+0x10])),
			}
		} else {
			samples[i] = CBIMSample{
				TRelUs:   le.Uint32(paySlice[off+0x00 : off+0x04]),
				DYaw:     int16(le.Uint16(paySlice[off+0x04 : off+0x06])),
				DPitch:   int16(le.Uint16(paySlice[off+0x06 : off+0x08])),
				DRoll:    int16(le.Uint16(paySlice[off+0x08 : off+0x0A])),
				IBISX:    int16(le.Uint16(paySlice[off+0x0A : off+0x0C])),
				IBISY:    int16(le.Uint16(paySlice[off+0x0C : off+0x0E])),
				IBISRoll: int16(le.Uint16(paySlice[off+0x0E : off+0x10])),
				AxQ14:    int16(le.Uint16(paySlice[off+0x10 : off+0x12])),
				AyQ14:    int16(le.Uint16(paySlice[off+0x12 : off+0x14])),
				AzQ14:    int16(le.Uint16(paySlice[off+0x14 : off+0x16])),
				Flags:    le.Uint16(paySlice[off+0x16 : off+0x18]),
			}
		}
		if i > 0 && samples[i].TRelUs <= samples[i-1].TRelUs {
			return nil, fmt.Errorf("CBIM non-monotonic sample[%d] t_rel_us=%d <= prev %d",
				i, samples[i].TRelUs, samples[i-1].TRelUs)
		}
	}

	return &CBIMPacket{
		Header:        hdr,
		Frames:        frames,
		Samples:       samples,
		EffectiveNm:   pitchNm,
		SampleStride:  stride,
		TotalBytes:    totalBytes,
		FileSize:      len(raw),
		TrailingBytes: len(raw) - totalBytes,
	}, nil
}

// EncodeCBIM serializes pkt into an exact "CBIM" v1 binary image with split
// payload_crc32 and header_crc32 matching ext_cevaburst_imu.c:cbrs_imu_build_packet().
func EncodeCBIM(pkt *CBIMPacket) ([]byte, error) {
	if pkt == nil {
		return nil, fmt.Errorf("nil CBIMPacket")
	}
	if len(pkt.Frames) == 0 || len(pkt.Frames) > CBIMMaxFrames {
		return nil, fmt.Errorf("CBIM invalid frame_count %d (want 1..%d)", len(pkt.Frames), CBIMMaxFrames)
	}
	if len(pkt.Samples) < 2 || len(pkt.Samples) > CBIMMaxSamples {
		return nil, fmt.Errorf("CBIM invalid sample_count %d (want 2..%d)", len(pkt.Samples), CBIMMaxSamples)
	}
	h := pkt.Header
	if (h.AxisCfg & CBIMAccelMapMask) > CBIMAccelMapMax {
		return nil, fmt.Errorf("CBIM invalid axis_cfg accel_map %d", h.AxisCfg&CBIMAccelMapMask)
	}
	if h.SensorPitchNm != 0 && (h.SensorPitchNm < CBIMPitchMinNm || h.SensorPitchNm > CBIMPitchMaxNm) {
		return nil, fmt.Errorf("CBIM invalid sensor_pitch_nm %d", h.SensorPitchNm)
	}
	isCompact := (h.Flags & CBIMFlagCompact16B) != 0
	if isCompact && (h.Flags&CBIMFlagHasIBISRaw) != 0 {
		return nil, fmt.Errorf("CBIM contradicting flags: COMPACT_16B | HAS_IBIS_RAW")
	}
	for i := 1; i < len(pkt.Samples); i++ {
		if pkt.Samples[i].TRelUs <= pkt.Samples[i-1].TRelUs {
			return nil, fmt.Errorf("CBIM non-monotonic sample[%d] t_rel_us=%d <= prev %d",
				i, pkt.Samples[i].TRelUs, pkt.Samples[i-1].TRelUs)
		}
	}

	stride := CBIMSample24Size
	if isCompact {
		stride = CBIMSample16Size
	}
	framesBytes := len(pkt.Frames) * CBIMFrameMetaSize
	samplesBytes := len(pkt.Samples) * stride
	payBytes := framesBytes + samplesBytes
	totalBytes := CBIMHdrBytes + payBytes
	if totalBytes > CBIMMaxPacketSize {
		return nil, fmt.Errorf("CBIM total size %d B exceeds 64 KiB cap", totalBytes)
	}

	out := make([]byte, totalBytes)
	le := binary.LittleEndian
	le.PutUint32(out[0x00:0x04], CBIMMagic)
	le.PutUint16(out[0x04:0x06], CBIMVersion)
	le.PutUint16(out[0x06:0x08], CBIMHdrBytes)
	le.PutUint32(out[0x08:0x0C], h.Flags)
	le.PutUint32(out[0x0C:0x10], h.FirstFID)
	le.PutUint16(out[0x10:0x12], uint16(len(pkt.Frames)))
	le.PutUint16(out[0x12:0x14], uint16(len(pkt.Samples)))
	le.PutUint32(out[0x14:0x18], h.Focal10x)
	le.PutUint32(out[0x18:0x1C], h.SensorPitchNm)
	le.PutUint32(out[0x1C:0x20], h.ReadoutUs)
	le.PutUint16(out[0x20:0x22], h.ImgW)
	le.PutUint16(out[0x22:0x24], h.ImgH)
	le.PutUint32(out[0x24:0x28], h.AxisCfg)
	le.PutUint64(out[0x28:0x30], h.TBaseUs)
	le.PutUint32(out[0x30:0x34], uint32(payBytes))
	le.PutUint32(out[0x34:0x38], 0)

	pay := out[CBIMHdrBytes:]
	for i, fm := range pkt.Frames {
		off := i * CBIMFrameMetaSize
		le.PutUint32(pay[off+0x00:off+0x04], fm.FID)
		le.PutUint32(pay[off+0x04:off+0x08], fm.TStartUs)
		le.PutUint32(pay[off+0x08:off+0x0C], fm.ExposureUs)
		le.PutUint32(pay[off+0x0C:off+0x10], fm.Flags)
	}
	for i, sp := range pkt.Samples {
		off := framesBytes + i*stride
		le.PutUint32(pay[off+0x00:off+0x04], sp.TRelUs)
		le.PutUint16(pay[off+0x04:off+0x06], uint16(sp.DYaw))
		le.PutUint16(pay[off+0x06:off+0x08], uint16(sp.DPitch))
		le.PutUint16(pay[off+0x08:off+0x0A], uint16(sp.DRoll))
		if isCompact {
			le.PutUint16(pay[off+0x0A:off+0x0C], uint16(sp.AxQ14))
			le.PutUint16(pay[off+0x0C:off+0x0E], uint16(sp.AyQ14))
			le.PutUint16(pay[off+0x0E:off+0x10], uint16(sp.AzQ14))
		} else {
			le.PutUint16(pay[off+0x0A:off+0x0C], uint16(sp.IBISX))
			le.PutUint16(pay[off+0x0C:off+0x0E], uint16(sp.IBISY))
			le.PutUint16(pay[off+0x0E:off+0x10], uint16(sp.IBISRoll))
			le.PutUint16(pay[off+0x10:off+0x12], uint16(sp.AxQ14))
			le.PutUint16(pay[off+0x12:off+0x14], uint16(sp.AyQ14))
			le.PutUint16(pay[off+0x14:off+0x16], uint16(sp.AzQ14))
			le.PutUint16(pay[off+0x16:off+0x18], sp.Flags)
		}
	}

	le.PutUint32(out[0x38:0x3C], crc32.ChecksumIEEE(pay))
	le.PutUint32(out[0x3C:0x40], crc32.ChecksumIEEE(out[:CBIMHdrCRCLen]))
	return out, nil
}

// CBIMHorizon holds gravity-derived horizon roll and pitch estimates.
type CBIMHorizon struct {
	Valid          bool       `json:"valid"`
	RollDeg        float64    `json:"roll_deg"`
	PitchDeg       float64    `json:"pitch_deg"`
	GravityMagG    float64    `json:"gravity_mag_g"`
	MedianAccelQ14 [3]int16   `json:"median_accel_q14"`
	CanonicalGravG [3]float64 `json:"canonical_grav_g"` // [Right, Up, Forward] in g
}

// EstimateCBIMHorizonFromVec maps raw Q14 accelerometer readings into canonical
// (Right, Up, Forward) camera axes using axis_cfg and computes horizon roll & pitch
// matching firmware/nknmod/ext_cevaburst_imu.c:cbrs_imu_estimate_horizon_from_vec().
func EstimateCBIMHorizonFromVec(axQ14, ayQ14, azQ14 int16, axisCfg uint32) (CBIMHorizon, error) {
	if (axisCfg & CBIMAccelMapMask) > CBIMAccelMapMax {
		return CBIMHorizon{}, fmt.Errorf("invalid CBIM axis_cfg accel_map %d", axisCfg&CBIMAccelMapMask)
	}
	var r, u, f float64
	switch axisCfg & CBIMAccelMapMask {
	case CBIMAccelMapZUp:
		r, u, f = float64(ayQ14), float64(azQ14), float64(axQ14)
	case CBIMAccelMapZ8PCB:
		r, u, f = float64(ayQ14), -float64(axQ14), float64(azQ14)
	default: // CBIMAccelMapCamYUp
		r, u, f = float64(axQ14), float64(ayQ14), float64(azQ14)
	}
	magQ14 := math.Sqrt(r*r + u*u + f*f)
	magG := magQ14 / cbimQ14One
	hor := CBIMHorizon{
		GravityMagG:    magG,
		MedianAccelQ14: [3]int16{axQ14, ayQ14, azQ14},
		CanonicalGravG: [3]float64{r / cbimQ14One, u / cbimQ14One, f / cbimQ14One},
	}
	if magG < 0.5 || magG > 1.5 {
		return hor, nil
	}
	hor.Valid = true
	hor.RollDeg = math.Atan2(r, u) * radToDeg
	hor.PitchDeg = math.Atan2(f, math.Hypot(r, u)) * radToDeg
	return hor, nil
}

func cbimFrameSampleRange(pkt *CBIMPacket, frameIdx int) (int, int) {
	fm := pkt.Frames[frameIdx]
	dur := uint64(fm.ExposureUs) + uint64(pkt.Header.ReadoutUs)
	mid := uint64(fm.TStartUs) + (dur >> 1)
	half := dur >> 1
	if half < cbimMinWinHalfUs {
		half = cbimMinWinHalfUs
	}
	var wLo uint64
	if mid > half {
		wLo = mid - half
	}
	wHi := mid + half
	n := len(pkt.Samples)
	lo := 0
	for lo+1 < n && uint64(pkt.Samples[lo].TRelUs) < wLo {
		lo++
	}
	hi := lo
	for hi+1 < n && uint64(pkt.Samples[hi+1].TRelUs) <= wHi {
		hi++
	}
	if hi == lo {
		if hi+1 < n {
			hi++
		} else if lo > 0 {
			lo--
		}
	}
	return lo, hi
}

func cbimMedianInt16(vals []int16) int16 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int16(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	n := len(cp)
	if n&1 != 0 {
		return cp[n/2]
	}
	return int16((int32(cp[n/2-1]) + int32(cp[n/2])) / 2)
}

func cbimDivRoundInt64(num, den int64) int64 {
	if den <= 0 {
		return 0
	}
	if num >= 0 {
		return (num + (den >> 1)) / den
	}
	return -(((-num) + (den >> 1)) / den)
}

// CBIMSummary holds structured inspection telemetry for `nknopen z8 gyro inspect <file.BIM>`.
type CBIMSummary struct {
	Format           string       `json:"format"`
	Compact16B       bool         `json:"compact_16b"`
	HasIBISRaw       bool         `json:"has_ibis_raw"`
	IBISComp         bool         `json:"ibis_comp"`
	DisableIBIS      bool         `json:"disable_ibis"`
	HasAccel         bool         `json:"has_accel"`
	RawPre           bool         `json:"rawpre"`
	Flags            uint32       `json:"flags"`
	FlagsNames       []string     `json:"flags_names,omitempty"`
	FirstFID         uint32       `json:"first_fid"`
	FirstFIDHex      string       `json:"first_fid_hex"`
	FrameCount       int          `json:"frame_count"`
	PrereleaseFrames int          `json:"prerelease_frames"`
	SampleCount      int          `json:"sample_count"`
	SampleStride     int          `json:"sample_stride"`
	TotalBytes       int          `json:"total_bytes"`
	TrailingBytes    int          `json:"trailing_bytes,omitempty"`
	DurationMs       float64      `json:"duration_ms"`
	SampleRateHz     float64      `json:"sample_rate_hz"`
	FocalMm          float64      `json:"focal_mm"`
	SensorPitchNm    uint32       `json:"sensor_pitch_nm"`
	ReadoutMs        float64      `json:"readout_ms"`
	ImgW             uint16       `json:"img_w"`
	ImgH             uint16       `json:"img_h"`
	AxisCfg          uint32       `json:"axis_cfg"`
	AxisMapName      string       `json:"axis_map_name"`
	TBaseUs          uint64       `json:"t_base_us"`
	HeaderCRC32Hex   string       `json:"header_crc32_hex"`
	PayloadCRC32Hex  string       `json:"payload_crc32_hex"`
	Horizon          *CBIMHorizon `json:"horizon,omitempty"`
}

// SummarizeCBIM computes summary metrics, sample rate, and burst-median gravity
// horizon roll & pitch for a parsed CBIM v1 packet.
func SummarizeCBIM(pkt *CBIMPacket) *CBIMSummary {
	if pkt == nil {
		return nil
	}
	h := pkt.Header
	prerelease := 0
	for _, fm := range pkt.Frames {
		if fm.Flags&CBIMFrameFlagPrerelease != 0 {
			prerelease++
		}
	}
	var durMs, rateHz float64
	if len(pkt.Samples) >= 2 {
		spanUs := uint64(pkt.Samples[len(pkt.Samples)-1].TRelUs) - uint64(pkt.Samples[0].TRelUs)
		durMs = float64(spanUs) / 1000.0
		if spanUs > 0 {
			rateHz = float64(len(pkt.Samples)-1) / (float64(spanUs) * 1e-6)
		}
	}

	var hor *CBIMHorizon
	if h.Flags&CBIMFlagHasAccel != 0 && len(pkt.Frames) > 0 && len(pkt.Samples) > 0 {
		fx := make([]int16, len(pkt.Frames))
		fy := make([]int16, len(pkt.Frames))
		fz := make([]int16, len(pkt.Frames))
		for k := range pkt.Frames {
			lo, hi := cbimFrameSampleRange(pkt, k)
			var sx, sy, sz int64
			cnt := int64(hi - lo + 1)
			for i := lo; i <= hi; i++ {
				sx += int64(pkt.Samples[i].AxQ14)
				sy += int64(pkt.Samples[i].AyQ14)
				sz += int64(pkt.Samples[i].AzQ14)
			}
			fx[k] = int16(cbimDivRoundInt64(sx, cnt))
			fy[k] = int16(cbimDivRoundInt64(sy, cnt))
			fz[k] = int16(cbimDivRoundInt64(sz, cnt))
		}
		mx, my, mz := cbimMedianInt16(fx), cbimMedianInt16(fy), cbimMedianInt16(fz)
		if hv, err := EstimateCBIMHorizonFromVec(mx, my, mz, h.AxisCfg); err == nil {
			hor = &hv
		}
	}

	return &CBIMSummary{
		Format:           "cbim_v1",
		Compact16B:       pkt.IsCompact16B(),
		HasIBISRaw:       pkt.HasIBISRaw(),
		IBISComp:         (h.Flags & CBIMFlagIBISComp) != 0,
		DisableIBIS:      (h.Flags & CBIMFlagDisableIBIS) != 0,
		HasAccel:         (h.Flags & CBIMFlagHasAccel) != 0,
		RawPre:           (h.Flags & CBIMFlagRawPre) != 0,
		Flags:            h.Flags,
		FlagsNames:       FormatCBIMFlags(h.Flags),
		FirstFID:         h.FirstFID,
		FirstFIDHex:      fmt.Sprintf("0x%08x", h.FirstFID),
		FrameCount:       int(h.FrameCount),
		PrereleaseFrames: prerelease,
		SampleCount:      int(h.SampleCount),
		SampleStride:     pkt.SampleStride,
		TotalBytes:       pkt.TotalBytes,
		TrailingBytes:    pkt.TrailingBytes,
		DurationMs:       durMs,
		SampleRateHz:     rateHz,
		FocalMm:          float64(h.Focal10x) / 10.0,
		SensorPitchNm:    pkt.EffectiveNm,
		ReadoutMs:        float64(h.ReadoutUs) / 1000.0,
		ImgW:             h.ImgW,
		ImgH:             h.ImgH,
		AxisCfg:          h.AxisCfg,
		AxisMapName:      CBIMAccelMapName(h.AxisCfg),
		TBaseUs:          h.TBaseUs,
		HeaderCRC32Hex:   fmt.Sprintf("0x%08x", h.HeaderCRC32),
		PayloadCRC32Hex:  fmt.Sprintf("0x%08x", h.PayloadCRC32),
		Horizon:          hor,
	}
}

// FormatCBIMSummary writes a human-readable summary of a validated CBIM v1 .BIM file.
func FormatCBIMSummary(w io.Writer, s *CBIMSummary, source string) {
	if w == nil || s == nil {
		return
	}
	layout := "24 B/sample (Full)"
	if s.Compact16B {
		layout = "16 B/sample (Compact)"
	}
	fmt.Fprintf(w, "Nikon Z 8 Burst 6-Axis IMU Sidecar (CBIM v1, %d B, %s)\n", s.TotalBytes, layout)
	if source != "" {
		fmt.Fprintf(w, "  File        : %s\n", source)
	}
	flagsStr := "none"
	if len(s.FlagsNames) > 0 {
		flagsStr = strings.Join(s.FlagsNames, "|")
	}
	fmt.Fprintf(w, "  Flags       : 0x%08x [%s]\n", s.Flags, flagsStr)
	fmt.Fprintf(w, "  Burst       : first_fid=%s  frames=%d (prerelease=%d)  rawpre=%v\n",
		s.FirstFIDHex, s.FrameCount, s.PrereleaseFrames, s.RawPre)
	fmt.Fprintf(w, "  Optics      : focal=%.1f mm  readout=%.3f ms  sensor=%dx%d  pitch=%d nm\n",
		s.FocalMm, s.ReadoutMs, s.ImgW, s.ImgH, s.SensorPitchNm)
	fmt.Fprintf(w, "  IMU Samples : %d  duration=%.2f ms  rate=%.2f Hz  axis_cfg=0x%x (%s)\n",
		s.SampleCount, s.DurationMs, s.SampleRateHz, s.AxisCfg, s.AxisMapName)
	if s.Horizon != nil {
		if s.Horizon.Valid {
			fmt.Fprintf(w, "  Horizon     : roll=%+.2f deg  pitch=%+.2f deg  |g|=%.3fg  median_q14=(%d,%d,%d)\n",
				s.Horizon.RollDeg, s.Horizon.PitchDeg, s.Horizon.GravityMagG,
				s.Horizon.MedianAccelQ14[0], s.Horizon.MedianAccelQ14[1], s.Horizon.MedianAccelQ14[2])
		} else {
			fmt.Fprintf(w, "  Horizon     : invalid gravity magnitude |g|=%.3fg (outside 0.5..1.5g)\n", s.Horizon.GravityMagG)
		}
	}
	fmt.Fprintf(w, "  CRC-32      : header=%s  payload=%s (VERIFIED)\n", s.HeaderCRC32Hex, s.PayloadCRC32Hex)
	if s.TrailingBytes > 0 {
		fmt.Fprintf(w, "  Trailing    : %d B\n", s.TrailingBytes)
	}
}

// BIM2GCSVOptions controls CBIM v1 -> Gyroflow v1.3 .GCSV conversion.
type BIM2GCSVOptions struct {
	// IBISComp overrides IBIS optical compensation when non-nil. When nil,
	// compensation is enabled automatically iff HAS_IBIS_RAW is set and
	// DISABLE_IBIS is clear.
	IBISComp *bool
	// AlignFrame0 shifts emitted timestamps relative to frames[0].t_start_us.
	AlignFrame0 bool
}

// ComputeCBIMGyroRate mirrors firmware/nknmod/mod_gyro.c:mod_gyro_compute_rate()
// with exact 64-bit integer rounding (0-LSB parity). Returns ok=false when dt_us
// lies outside [2000, 200000] us.
func ComputeCBIMGyroRate(prev, cur CBIMSample, applyIBIS bool, focal10x uint32) (gx, gy, gz int32, ok bool) {
	if cur.TRelUs <= prev.TRelUs {
		return 0, 0, 0, false
	}
	dtU64 := uint64(cur.TRelUs) - uint64(prev.TRelUs)
	if dtU64 < CBIMRateDtMinUs || dtU64 > CBIMRateDtMaxUs {
		return 0, 0, 0, false
	}
	dtUs := int64(dtU64)
	denBody := dtUs * 1000

	gx64 := cbimDivRoundInt64(int64(cur.DPitch)*cbimBodyRateMul, denBody)
	gy64 := cbimDivRoundInt64(int64(cur.DYaw)*cbimBodyRateMul, denBody)
	var gz64 int64

	if applyIBIS {
		if focal10x >= CBIMFocalMin10x && focal10x <= CBIMFocalMax10x {
			dIbisX := int64(cur.IBISX) - int64(prev.IBISX)
			dIbisY := int64(cur.IBISY) - int64(prev.IBISY)
			denIbis := int64(focal10x) * dtUs
			gy64 -= cbimDivRoundInt64(dIbisX*cbimIBISRateMul, denIbis)
			gx64 += cbimDivRoundInt64(dIbisY*cbimIBISRateMul, denIbis)
		}
		dRollEff := int64(cur.DRoll) + (int64(cur.IBISRoll) - int64(prev.IBISRoll))
		gz64 = cbimDivRoundInt64(dRollEff*cbimBodyRateMul, denBody)
	} else {
		gz64 = cbimDivRoundInt64(int64(cur.DRoll)*cbimBodyRateMul, denBody)
	}
	return int32(gx64), int32(gy64), int32(gz64), true
}

// ConvertCBIMToGCSV converts a validated CBIM v1 burst IMU packet into a standard
// 6-axis Gyroflow v1.3 .GCSV stream matching firmware/nknmod/mod_gyro.c bit-for-bit.
// Returns the number of emitted CSV sample rows.
func ConvertCBIMToGCSV(pkt *CBIMPacket, opts BIM2GCSVOptions, w io.Writer) (int, error) {
	if pkt == nil || w == nil {
		return 0, fmt.Errorf("bim2gcsv: nil packet or writer")
	}
	if len(pkt.Samples) < 2 {
		return 0, fmt.Errorf("bim2gcsv: need >= 2 samples, got %d", len(pkt.Samples))
	}

	h := pkt.Header
	wantIBIS := pkt.HasIBISRaw() && (h.Flags&CBIMFlagDisableIBIS) == 0
	if opts.IBISComp != nil {
		wantIBIS = *opts.IBISComp
	}
	applyIBIS := wantIBIS && pkt.HasIBISRaw() && (h.Flags&CBIMFlagIBISComp) == 0
	noteIBIS := 0
	if applyIBIS || (h.Flags&CBIMFlagIBISComp) != 0 {
		noteIBIS = 1
	}

	modeTag := "still"
	if h.Flags&CBIMFlagRawPre != 0 {
		modeTag = "rawpre"
	}

	var b strings.Builder
	b.WriteString("GYROFLOW IMU LOG\n")
	b.WriteString("version,1.3\n")
	b.WriteString("id,Nikon_Z8_v312\n")
	b.WriteString("orientation,XYZ\n")
	if h.ReadoutUs > 0 {
		fmt.Fprintf(&b, "frame_readout_time,%d.%03d\n", h.ReadoutUs/1000, h.ReadoutUs%1000)
	}
	fmt.Fprintf(&b, "note,mode=%s;lens_mm=%d.%d;ibis_comp=%d;src=CBIM_v1\n",
		modeTag, h.Focal10x/10, h.Focal10x%10, noteIBIS)
	b.WriteString("tscale,0.000001\n")
	b.WriteString("gscale,0.00001\n")
	b.WriteString("ascale,0.00006103515625\n")
	b.WriteString("t,gx,gy,gz,ax,ay,az\n")

	var tOffset int64
	if opts.AlignFrame0 && len(pkt.Frames) > 0 {
		tOffset = int64(pkt.Frames[0].TStartUs)
	}

	rows := 0
	var lastT int64
	for i := 1; i < len(pkt.Samples); i++ {
		prev := pkt.Samples[i-1]
		cur := pkt.Samples[i]
		gx, gy, gz, ok := ComputeCBIMGyroRate(prev, cur, applyIBIS, h.Focal10x)
		if !ok {
			continue
		}
		dtUs := uint64(cur.TRelUs) - uint64(prev.TRelUs)
		tMid := int64(prev.TRelUs) + int64(dtUs>>1) - tOffset
		if rows > 0 && tMid <= lastT {
			tMid = lastT + 1
		}
		lastT = tMid
		fmt.Fprintf(&b, "%d,%d,%d,%d,%d,%d,%d\n",
			tMid, gx, gy, gz, cur.AxQ14, cur.AyQ14, cur.AzQ14)
		rows++
	}
	if rows == 0 {
		return 0, fmt.Errorf("bim2gcsv: zero valid intervals within dt=[%d..%d] us", CBIMRateDtMinUs, CBIMRateDtMaxUs)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return 0, err
	}
	return rows, nil
}
