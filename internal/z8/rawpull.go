// SPDX-License-Identifier: Apache-2.0
// Nikon Z8 (v3.12 / EXPEED 7 SC2007 + IMX609) USB CMOS RAW buffer acquisition
// (0xF068/0xF069), sensor/LiveView ROI readout (0xF06B), zero-card-wear SDRAM
// full-resolution NEF capture (0x9207 + 0x941C + 0x1009/0x9431), and per-frame
// Bayer/black/clip statistics for Stage 2 physical DGO discrimination.
package z8

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
	"nknopen/internal/transport"
)

// Z8 v3.12 service RAW buffer (0xF068/0xF069/0xF06B) and SDRAM capture constants.
const (
	// RawBufValidSlotMask is the exact bitmask validated by Z8 v3.12 0x4080a848
	// for 0xF068 p2=slot: valid slots are 2, 3, 7, 13, 14, 15.
	RawBufValidSlotMask uint32 = 0xE08C

	DefaultRawPullSlot       uint32 = 3
	DefaultRawPullChunk      uint32 = 262144 // 256 KiB USB3-friendly chunk
	RawBufHeaderSize         uint32 = 24
	RawROIHeaderSize         uint32 = 16
	DefaultSDRAMTimeout             = 15 * time.Second
	DefaultSDRAMPollInterval        = 50 * time.Millisecond
	DefaultPartial64Chunk    uint32 = 1024 * 1024 // 1 MiB chunk for 0x9431
)

// ValidRawBufSlots lists all 0xF068 slot indices accepted by Z8 v3.12 (0xE08C).
var ValidRawBufSlots = []uint32{2, 3, 7, 13, 14, 15}

// ValidateRawBufSlot checks a 0xF068 slot selector against bitmask 0xE08C.
func ValidateRawBufSlot(slot uint32) error {
	if slot >= 16 || ((uint32(1)<<slot)&RawBufValidSlotMask) == 0 {
		return fmt.Errorf("invalid 0xF068 slot %d: valid slots are 2, 3, 7, 13, 14, 15 (bitmask 0x%04X)",
			slot, RawBufValidSlotMask)
	}
	return nil
}

// DescribeRawBufSlot returns verified Z8 v3.12 slot metadata.
func DescribeRawBufSlot(slot uint32) string {
	switch slot {
	case 2:
		return "Format 5, Mode 0 small stream 2756x1836 14-bit packed (pitch=4832, 8,871,552 B)"
	case 3:
		return "Format 4, Mode 0 small stream 2880x1874 16-bit unpacked (pitch=5760, 10,794,240 B)"
	case 7:
		return "Format 0 primary/full-frame capture candidate"
	case 13:
		return "Format 7 raw buffer slot"
	case 14:
		return "Format 0 primary/full-frame capture candidate (alt)"
	case 15:
		return "Format 4 raw buffer slot (alt)"
	default:
		return fmt.Sprintf("unsupported slot %d", slot)
	}
}

// ValidateRawBufHeader validates a decoded 24-byte 0xF068 descriptor header.
func ValidateRawBufHeader(hdr RawBufHeader) error {
	if hdr.HeaderLen != RawBufHeaderSize {
		return fmt.Errorf("0xF068 header_len=%d, want %d", hdr.HeaderLen, RawBufHeaderSize)
	}
	if hdr.Width == 0 || hdr.Height == 0 || hdr.Pitch == 0 {
		return fmt.Errorf("0xF068 invalid geometry: %dx%d pitch=%d", hdr.Width, hdr.Height, hdr.Pitch)
	}
	if hdr.PayloadLen == 0 {
		return fmt.Errorf("0xF068 empty payload_len=0")
	}
	minBytes := uint64(hdr.Pitch) * uint64(hdr.Height)
	if minBytes > uint64(hdr.PayloadLen) {
		return fmt.Errorf("0xF068 payload_len=%d smaller than pitch*height=%d (%d*%d)",
			hdr.PayloadLen, minBytes, hdr.Pitch, hdr.Height)
	}
	return nil
}

// FrameStats holds per-frame Bayer, black-level, and highlight-clipping summary
// metrics used to verify Stage 2 physical DGO conversion-gain jumps.
type FrameStats struct {
	Width           uint32     `json:"width"`
	Height          uint32     `json:"height"`
	Pitch           uint32     `json:"pitch"`
	PixelCount      uint64     `json:"pixel_count"`
	BitDepthHint    int        `json:"bit_depth_hint"`
	Min             uint16     `json:"min_adu"`
	Max             uint16     `json:"max_adu"`
	Mean            float64    `json:"mean_adu"`
	StdDev          float64    `json:"stddev_adu"`
	P01             uint16     `json:"p01_adu"`
	Median          uint16     `json:"median_adu"`
	P99             uint16     `json:"p99_adu"`
	BlackRefADU     float64    `json:"black_ref_adu"`
	MeanNet         float64    `json:"mean_net_adu"`
	BayerMeans      [4]float64 `json:"bayer_means_adu"`
	BayerNetMeans   [4]float64 `json:"bayer_net_means_adu"`
	BelowBlackCount uint64     `json:"below_black_count"`
	BelowBlackPct   float64    `json:"below_black_pct"`
	ClipThreshold   uint16     `json:"clip_threshold_adu"`
	ClipCount       uint64     `json:"clip_count"`
	ClipPct         float64    `json:"clip_pct"`
}

// ComputeFrameStatsU16LE computes mean, black-level, Bayer-phase, and clipping
// statistics over a 16-bit little-endian unpacked RAW pixel buffer.
func ComputeFrameStatsU16LE(raw []byte, width, height, pitch uint32) (*FrameStats, error) {
	return computeFrameStatsU16LE(raw, width, height, pitch, 0)
}

func computeFrameStatsU16LE(raw []byte, width, height, pitch uint32, hintBits int) (*FrameStats, error) {
	if width == 0 || height == 0 {
		return nil, fmt.Errorf("invalid frame dimensions %dx%d", width, height)
	}
	rowBytes := uint64(width) * 2
	if uint64(pitch) < rowBytes {
		return nil, fmt.Errorf("pitch %d < width*2 (%d)", pitch, rowBytes)
	}
	need := uint64(pitch) * uint64(height)
	if uint64(len(raw)) < need {
		return nil, fmt.Errorf("raw buffer too short: got %dB, need >= %dB", len(raw), need)
	}

	hist := make([]uint64, 65536)
	var sum float64
	var sumSq float64
	var bayerSum [4]float64
	var bayerCnt [4]uint64
	minV := uint16(65535)
	maxV := uint16(0)

	for y := uint32(0); y < height; y++ {
		rowOff := int(uint64(y) * uint64(pitch))
		yPhase := (y & 1) << 1
		for x := uint32(0); x < width; x++ {
			off := rowOff + int(x)*2
			v := binary.LittleEndian.Uint16(raw[off : off+2])
			hist[v]++
			fv := float64(v)
			sum += fv
			sumSq += fv * fv
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			ph := yPhase | (x & 1)
			bayerSum[ph] += fv
			bayerCnt[ph]++
		}
	}

	n := uint64(width) * uint64(height)
	fn := float64(n)
	mean := sum / fn
	variance := (sumSq / fn) - (mean * mean)
	if variance < 0 {
		variance = 0
	}

	// Detect nominal IMX609 bit depth & optical black pedestal:
	// 12-bit auxiliary stream -> OB=252, clip=4095;
	// 14-bit main stream      -> OB=1008, clip=16383;
	// 16-bit full scale       -> OB=0, clip=65535.
	bitDepth := 16
	blackRef := 0.0
	clipThresh := uint16(65535)
	switch {
	case hintBits == 14 && maxV <= 16383:
		bitDepth = 14
		blackRef = 1008.0
		clipThresh = 16383
	case hintBits == 12 && maxV <= 4095:
		bitDepth = 12
		blackRef = 252.0
		clipThresh = 4095
	case maxV <= 4095:
		bitDepth = 12
		blackRef = 252.0
		clipThresh = 4095
	case maxV <= 16383:
		bitDepth = 14
		blackRef = 1008.0
		clipThresh = 16383
	}

	percentile := func(p float64) uint16 {
		target := uint64(math.Floor(p * float64(n-1)))
		var acc uint64
		for val := 0; val < 65536; val++ {
			acc += hist[val]
			if acc > target {
				return uint16(val)
			}
		}
		return maxV
	}

	var belowBlack uint64
	blackInt := int(blackRef)
	for v := 0; v < blackInt && v < 65536; v++ {
		belowBlack += hist[v]
	}
	var clipCnt uint64
	for v := int(clipThresh); v < 65536; v++ {
		clipCnt += hist[v]
	}

	var bMeans [4]float64
	var bNet [4]float64
	for i := 0; i < 4; i++ {
		if bayerCnt[i] > 0 {
			bMeans[i] = bayerSum[i] / float64(bayerCnt[i])
			bNet[i] = bMeans[i] - blackRef
		}
	}

	return &FrameStats{
		Width:           width,
		Height:          height,
		Pitch:           pitch,
		PixelCount:      n,
		BitDepthHint:    bitDepth,
		Min:             minV,
		Max:             maxV,
		Mean:            mean,
		StdDev:          math.Sqrt(variance),
		P01:             percentile(0.01),
		Median:          percentile(0.50),
		P99:             percentile(0.99),
		BlackRefADU:     blackRef,
		MeanNet:         mean - blackRef,
		BayerMeans:      bMeans,
		BayerNetMeans:   bNet,
		BelowBlackCount: belowBlack,
		BelowBlackPct:   100.0 * float64(belowBlack) / fn,
		ClipThreshold:   clipThresh,
		ClipCount:       clipCnt,
		ClipPct:         100.0 * float64(clipCnt) / fn,
	}, nil
}

// ComputeFrameStatsForRawBuf computes pixel statistics when the 0xF068 buffer
// uses an unpacked 16-bit LE pixel layout (e.g. Slot 3 Format 4, pitch >= width*2).
// Packed formats (such as Slot 2 Format 5 14-bit packed) return nil cleanly.
func ComputeFrameStatsForRawBuf(hdr RawBufHeader, raw []byte) *FrameStats {
	if hdr.Format == 5 {
		return nil
	}
	if hdr.Width == 0 || hdr.Height == 0 || uint64(hdr.Pitch) < uint64(hdr.Width)*2 {
		return nil
	}
	hintBits := 0
	if hdr.Format == 0 {
		hintBits = 14
	}
	st, err := computeFrameStatsU16LE(raw, hdr.Width, hdr.Height, hdr.Pitch, hintBits)
	if err != nil {
		return nil
	}
	return st
}

// ---------------- command builders (WPD + direct USB safe) ----------------

func rawBufAcquireCmd(b *cmds.Builder, slot, mode uint32) cmds.Command {
	c := b.MemRead(0xf068, slot, mode, 0)
	// Override DataToRead size hint: p3 is mode (0|1), not byte length; 0xF068 returns 24 B.
	c.Msg = propkey.DataToRead(0x94ff, uint64(RawBufHeaderSize), c.Wire.Params...)
	return c
}

func rawBufChunkCmd(b *cmds.Builder, offset, length uint32) cmds.Command {
	return b.MemRead(0xf069, offset, length, 0)
}

func rawROICmd(b *cmds.Builder, x, y, w, h uint16) cmds.Command {
	p2 := (uint32(y) << 16) | uint32(x)
	p3 := (uint32(h) << 16) | uint32(w)
	c := b.MemRead(0xf06b, p2, p3, 0)
	// Override DataToRead size hint to 0 so WPD uses the camera-reported total size
	// instead of mistaking (h<<16)|w for a byte count.
	c.Msg = propkey.DataToRead(0x94ff, 0, c.Wire.Params...)
	return c
}

func ptpReadCmd(b *cmds.Builder, op uint16, params ...uint32) cmds.Command {
	c := b.Raw(op, params, nil)
	c.Danger = false
	c.Msg = propkey.DataToRead(op, 0, params...)
	return c
}

func ptpNoDataCmd(b *cmds.Builder, op uint16, params ...uint32) cmds.Command {
	c := b.Raw(op, params, nil)
	c.Danger = false
	c.Msg = propkey.NoDataPhase(op, params...)
	return c
}

// ---------------- 0xF068 / 0xF069 RAW buffer pull ----------------

// RawPullOptions configures a 0xF068 + 0xF069 service RAW capture and pull.
type RawPullOptions struct {
	Slot      uint32
	Mode      uint32
	ChunkSize uint32
	Progress  io.Writer
}

// RawPullResult holds the validated 24B descriptor, pulled bytes, timing, and stats.
type RawPullResult struct {
	CapturedAt   string       `json:"captured_at"`
	Slot         uint32       `json:"slot"`
	SlotDesc     string       `json:"slot_desc"`
	Mode         uint32       `json:"mode"`
	ChunkSize    uint32       `json:"chunk_size"`
	Header       RawBufHeader `json:"header"`
	BytesPulled  uint32       `json:"bytes_pulled"`
	Chunks       int          `json:"chunks"`
	ElapsedMs    float64      `json:"elapsed_ms"`
	ThroughputMB float64      `json:"throughput_mb_s,omitempty"`
	Stats        *FrameStats  `json:"stats,omitempty"`
	OutFile      string       `json:"out_file,omitempty"`
	Data         []byte       `json:"-"`
}

// PullRawBuffer acquires a service RAW frame via 0xF068 (validating slot against
// bitmask 0xE08C and mode < 2) and streams all PayloadLen bytes via 0xF069.
// Requires 0xF001 maintenance mode active. Camera auto-releases the DDR4 buffer
// when the final 0xF069 chunk reaches PayloadLen.
func PullRawBuffer(sess transport.Session, b *cmds.Builder, opts RawPullOptions) (*RawPullResult, error) {
	if err := ValidateRawBufSlot(opts.Slot); err != nil {
		return nil, err
	}
	if opts.Mode >= 2 {
		return nil, fmt.Errorf("invalid 0xF068 mode %d: must be 0 or 1", opts.Mode)
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultRawPullChunk
	}

	t0 := time.Now()
	acqRes, err := sess.Exec(rawBufAcquireCmd(b, opts.Slot, opts.Mode))
	if err != nil {
		return nil, fmt.Errorf("0xF068(slot=%d, mode=%d) transport error: %w", opts.Slot, opts.Mode, err)
	}
	if !DualLayerOK(acqRes) {
		return nil, fmt.Errorf("0xF068(slot=%d, mode=%d) rejected: %s (r1=0x%04x)",
			opts.Slot, opts.Mode, acqRes.String(), InnerR1(acqRes))
	}
	hdr, err := DecodeRawBufHeader(acqRes.Data)
	if err != nil {
		return nil, fmt.Errorf("0xF068 header decode: %w", err)
	}
	if err := ValidateRawBufHeader(hdr); err != nil {
		return nil, fmt.Errorf("0xF068 header validation: %w", err)
	}

	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "0xF068 acquired slot=%d mode=%d: fmt=%d %dx%d pitch=%d hdr=%dB payload=%dB (%.2f MiB)\n",
			opts.Slot, opts.Mode, hdr.Format, hdr.Width, hdr.Height, hdr.Pitch,
			hdr.HeaderLen, hdr.PayloadLen, float64(hdr.PayloadLen)/(1024.0*1024.0))
	}

	buf := make([]byte, 0, hdr.PayloadLen)
	var off uint32
	chunks := 0
	lastReport := uint32(0)

	for off < hdr.PayloadLen {
		rem := hdr.PayloadLen - off
		req := chunkSize
		if rem < req {
			req = rem
		}
		r2, err := sess.Exec(rawBufChunkCmd(b, off, req))
		if err != nil {
			return nil, fmt.Errorf("0xF069(off=0x%x, len=%d) transport error: %w", off, req, err)
		}
		if !DualLayerOK(r2) {
			return nil, fmt.Errorf("0xF069(off=0x%x, len=%d) rejected: %s (r1=0x%04x)",
				off, req, r2.String(), InnerR1(r2))
		}
		got := uint32(len(r2.Data))
		if got == 0 {
			return nil, fmt.Errorf("0xF069(off=0x%x, len=%d) returned 0 bytes before payload end (%d/%d)",
				off, req, off, hdr.PayloadLen)
		}
		if len(r2.Params) >= 2 && r2.Params[1] != 0 && r2.Params[1] != got {
			return nil, fmt.Errorf("0xF069(off=0x%x) r2=%d disagrees with data len=%d",
				off, r2.Params[1], got)
		}
		if got > rem {
			return nil, fmt.Errorf("0xF069(off=0x%x) overflow: got %dB > remaining %dB", off, got, rem)
		}
		buf = append(buf, r2.Data...)
		off += got
		chunks++

		if opts.Progress != nil && (off == hdr.PayloadLen || off-lastReport >= 1024*1024) {
			lastReport = off
			pct := 100.0 * float64(off) / float64(hdr.PayloadLen)
			fmt.Fprintf(opts.Progress, "  0xF069 chunk %d: %d / %d B (%.1f%%)\n", chunks, off, hdr.PayloadLen, pct)
		}
	}

	dt := time.Since(t0)
	elapsedMs := float64(dt.Microseconds()) / 1000.0
	var mbps float64
	if dt.Seconds() > 0 {
		mbps = (float64(off) / (1024.0 * 1024.0)) / dt.Seconds()
	}

	return &RawPullResult{
		CapturedAt:   time.Now().UTC().Format(time.RFC3339),
		Slot:         opts.Slot,
		SlotDesc:     DescribeRawBufSlot(opts.Slot),
		Mode:         opts.Mode,
		ChunkSize:    chunkSize,
		Header:       hdr,
		BytesPulled:  off,
		Chunks:       chunks,
		ElapsedMs:    elapsedMs,
		ThroughputMB: mbps,
		Stats:        ComputeFrameStatsForRawBuf(hdr, buf),
		Data:         buf,
	}, nil
}

// ---------------- 0xF06B sensor/LiveView crop ROI pull ----------------

// RawROIHeader decodes the 16-byte header returned by Z8 v3.12 0xF06B (0x4080ac70).
// Binary-verified layout:
//   - byte[0]: PixelFormat (from crop descriptor +0x04; 0 or 2)
//   - byte[1]: Channels (1 when PixelFormat==0, 3 when PixelFormat==2)
//   - byte[2..15]: 14 reserved/padding bytes
type RawROIHeader struct {
	PixelFormat   uint8  `json:"pixel_format"`
	Channels      uint8  `json:"channels"`
	ReservedHex   string `json:"reserved_hex"`
	HeaderLen     uint32 `json:"header_len"`
	PayloadLen    uint32 `json:"payload_len"`
	ReportedTotal uint32 `json:"reported_total,omitempty"`
}

// RawROIResult holds the decoded 16-byte header and pixel bytes from 0xF06B.
type RawROIResult struct {
	CapturedAt  string       `json:"captured_at"`
	X           uint16       `json:"x"`
	Y           uint16       `json:"y"`
	Width       uint16       `json:"width"`
	Height      uint16       `json:"height"`
	Header      RawROIHeader `json:"header"`
	ElapsedMs   float64      `json:"elapsed_ms"`
	Stats       *FrameStats  `json:"stats,omitempty"`
	OutFile     string       `json:"out_file,omitempty"`
	HeaderBytes []byte       `json:"-"`
	Pixels      []byte       `json:"-"`
}

// ParseROISpec parses "x,y,w,h" into validated 16-bit crop ROI coordinates.
func ParseROISpec(spec string) (x, y, w, h uint16, err error) {
	parts := strings.Split(strings.TrimSpace(spec), ",")
	if len(parts) != 4 {
		return 0, 0, 0, 0, fmt.Errorf("invalid --roi %q (want x,y,w,h)", spec)
	}
	var vals [4]uint64
	for i, p := range parts {
		v, perr := strconv.ParseUint(strings.TrimSpace(p), 0, 16)
		if perr != nil {
			return 0, 0, 0, 0, fmt.Errorf("invalid --roi component %d (%q): %w", i, p, perr)
		}
		vals[i] = v
	}
	x, y, w, h = uint16(vals[0]), uint16(vals[1]), uint16(vals[2]), uint16(vals[3])
	if w == 0 || h == 0 {
		return 0, 0, 0, 0, fmt.Errorf("invalid --roi %q: width and height must be > 0", spec)
	}
	if uint32(x)+uint32(w) > 0xFFFF || uint32(y)+uint32(h) > 0xFFFF {
		return 0, 0, 0, 0, fmt.Errorf("invalid --roi %q: x+w or y+h overflows uint16", spec)
	}
	return x, y, w, h, nil
}

// DecodeRawROIResponse parses a 0xF06B response (16-byte header + pixel bytes).
func DecodeRawROIResponse(data []byte, params []uint32) (RawROIHeader, []byte, error) {
	if len(data) < int(RawROIHeaderSize) {
		return RawROIHeader{}, nil, fmt.Errorf("0xF06B payload too short (%dB < %dB header)", len(data), RawROIHeaderSize)
	}
	var reported uint32
	if len(params) >= 2 {
		reported = params[1]
	}
	if reported != 0 && reported != uint32(len(data)) {
		return RawROIHeader{}, nil, fmt.Errorf("0xF06B r2=%d disagrees with response data len=%d", reported, len(data))
	}
	hdr := RawROIHeader{
		PixelFormat:   data[0],
		Channels:      data[1],
		ReservedHex:   hex.EncodeToString(data[2:16]),
		HeaderLen:     RawROIHeaderSize,
		PayloadLen:    uint32(len(data) - int(RawROIHeaderSize)),
		ReportedTotal: reported,
	}
	pixels := append([]byte(nil), data[RawROIHeaderSize:]...)
	return hdr, pixels, nil
}

// PullRawROI captures a cropped sensor/LiveView ROI window via 0xF06B
// (p2=(y<<16)|x, p3=(h<<16)|w). Requires 0xF001 maintenance mode active.
func PullRawROI(sess transport.Session, b *cmds.Builder, x, y, w, h uint16) (*RawROIResult, error) {
	if w == 0 || h == 0 {
		return nil, fmt.Errorf("0xF06B invalid ROI size %dx%d", w, h)
	}
	if uint32(x)+uint32(w) > 0xFFFF || uint32(y)+uint32(h) > 0xFFFF {
		return nil, fmt.Errorf("0xF06B ROI (%d,%d,%d,%d) overflows uint16 bounds", x, y, w, h)
	}
	t0 := time.Now()
	res, err := sess.Exec(rawROICmd(b, x, y, w, h))
	if err != nil {
		return nil, fmt.Errorf("0xF06B transport error: %w", err)
	}
	if !DualLayerOK(res) {
		return nil, fmt.Errorf("0xF06B(%d,%d,%d,%d) rejected: %s (r1=0x%04x)",
			x, y, w, h, res.String(), InnerR1(res))
	}
	hdr, pixels, err := DecodeRawROIResponse(res.Data, res.Params)
	if err != nil {
		return nil, err
	}
	var st *FrameStats
	if uint64(len(pixels)) == uint64(w)*uint64(h)*2 {
		st, _ = ComputeFrameStatsU16LE(pixels, uint32(w), uint32(h), uint32(w)*2)
	}
	return &RawROIResult{
		CapturedAt:  time.Now().UTC().Format(time.RFC3339),
		X:           x,
		Y:           y,
		Width:       w,
		Height:      h,
		Header:      hdr,
		ElapsedMs:   float64(time.Since(t0).Microseconds()) / 1000.0,
		Stats:       st,
		HeaderBytes: append([]byte(nil), res.Data[:RawROIHeaderSize]...),
		Pixels:      pixels,
	}, nil
}

// ---------------- 0x9207 + 0x941C + 0x1009 / 0x9431 SDRAM NEF ----------------

// SDRAMCaptureOptions configures zero-card-wear SDRAM full-frame capture.
type SDRAMCaptureOptions struct {
	WithAF           bool          // false => p1=0xFFFFFFFF (immediate no-AF); true => p1=0xFFFFFFFE
	UsePartial64     bool          // false => 0x1009 GetObject; true => chunked 0x9431 + 0x90C3 pop
	PartialChunkSize uint32        // chunk size for 0x9431 (default 1 MiB)
	Timeout          time.Duration // event wait timeout (default 15s)
	PollInterval     time.Duration // 0x941C poll interval (default 50ms)
	Progress         io.Writer
}

// SDRAMCaptureResult describes one captured SDRAM object (typically 45.7 MP 14-bit NEF).
type SDRAMCaptureResult struct {
	CapturedAt      string  `json:"captured_at"`
	ObjectHandle    uint32  `json:"object_handle"`
	ObjectHandleHex string  `json:"object_handle_hex"`
	FetchMethod     string  `json:"fetch_method"`
	ByteLen         int     `json:"byte_len"`
	FormatHint      string  `json:"format_hint"`
	ValidTIFFHeader bool    `json:"valid_tiff_header"`
	ElapsedMs       float64 `json:"elapsed_ms"`
	OutFile         string  `json:"out_file,omitempty"`
	Data            []byte  `json:"-"`
}

func detectCapturedFormat(data []byte) (hint string, validTIFF bool) {
	if len(data) >= 4 {
		if (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2a && data[3] == 0x00) ||
			(data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2a) {
			return "NEF/TIFF", true
		}
		if data[0] == 0xff && data[1] == 0xd8 {
			return "JPEG", false
		}
	}
	return "unknown", false
}

// CaptureSDRAMNEF executes a zero-card-wear SDRAM capture on Z8 v3.12:
//  1. 0x9207(p1=-1|-2, p2=1) RecInMedia(SDRAM)
//  2. Poll 0x941C(0) GetEventEx until 0xC101 ObjectAddedInSdram yields the FIFO head handle
//  3. Fetch full object via 0x1009 GetObject(handle) (auto-pops SDRAM FIFO head),
//     or chunked 0x9431 GetPartialObject64 + 0x90C3(handle) when UsePartial64 is set.
func CaptureSDRAMNEF(sess transport.Session, b *cmds.Builder, opts SDRAMCaptureOptions) (*SDRAMCaptureResult, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSDRAMTimeout
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = DefaultSDRAMPollInterval
	}
	partialChunk := opts.PartialChunkSize
	if partialChunk == 0 {
		partialChunk = DefaultPartial64Chunk
	}

	p1 := uint32(0xffffffff) // -1: immediate shutter release without AF
	if opts.WithAF {
		p1 = 0xfffffffe // -2: AF + shutter release
	}

	t0 := time.Now()
	deadline := t0.Add(timeout)

	// Step 1: trigger 0x9207(p1, p2=1 SDRAM) with brief retry on RCDeviceBusy (0x2019).
	var capRes transport.Result
	var capErr error
	for attempt := 0; attempt < 5; attempt++ {
		capRes, capErr = sess.Exec(ptpNoDataCmd(b, 0x9207, p1, 1))
		if capErr != nil {
			return nil, fmt.Errorf("0x9207(0x%x, 1) transport error: %w", p1, capErr)
		}
		if capRes.OK {
			break
		}
		if capRes.Code == ptp.RCDeviceBusy && time.Now().Before(deadline) {
			time.Sleep(poll)
			continue
		}
		return nil, fmt.Errorf("0x9207(0x%x, 1) rejected: %s", p1, capRes.String())
	}
	if !capRes.OK {
		return nil, fmt.Errorf("0x9207(0x%x, 1) stayed busy: %s", p1, capRes.String())
	}
	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "0x9207(0x%x, SDRAM) triggered; polling 0x941C for 0xC101 ObjectAddedInSdram...\n", p1)
	}

	// Step 2: poll 0x941C(p1=0) until 0xC101 ObjectAddedInSdram arrives.
	var handle uint32
	for handle == 0 {
		evRes, err := sess.Exec(ptpReadCmd(b, 0x941c, 0))
		if err != nil {
			return nil, fmt.Errorf("0x941C GetEventEx transport error: %w", err)
		}
		if !evRes.OK {
			if evRes.Code == ptp.RCDeviceBusy && time.Now().Before(deadline) {
				time.Sleep(poll)
				continue
			}
			return nil, fmt.Errorf("0x941C GetEventEx rejected: %s", evRes.String())
		}
		if len(evRes.Data) >= 4 {
			evs, derr := DecodeEventsEx(evRes.Data)
			if derr != nil {
				return nil, fmt.Errorf("0x941C decode: %w", derr)
			}
			for _, ev := range evs {
				switch ev.Code {
				case 0xC101: // ObjectAddedInSdram
					if len(ev.Params) > 0 && ev.Params[0] != 0 {
						handle = ev.Params[0]
					}
				case 0xC108: // RecordInterruptedError
					return nil, fmt.Errorf("SDRAM capture interrupted by camera event 0xC108 (params=%v)", ev.Params)
				}
				if handle != 0 {
					break
				}
			}
		}
		if handle != 0 {
			break
		}
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("timed out after %s waiting for 0xC101 ObjectAddedInSdram", timeout)
		}
		time.Sleep(poll)
	}

	if opts.Progress != nil {
		fmt.Fprintf(opts.Progress, "0xC101 ObjectAddedInSdram handle=0x%08x; fetching object...\n", handle)
	}

	// Step 3: pull object payload via 0x1009 GetObject or chunked 0x9431 + 0x90C3.
	var objData []byte
	fetchMethod := "0x1009_GetObject"
	if !opts.UsePartial64 {
		getRes, err := sess.Exec(ptpReadCmd(b, ptp.OCGetObject, handle))
		if err != nil {
			return nil, fmt.Errorf("0x1009 GetObject(0x%08x) transport error: %w", handle, err)
		}
		if !getRes.OK {
			return nil, fmt.Errorf("0x1009 GetObject(0x%08x) rejected: %s", handle, getRes.String())
		}
		if len(getRes.Data) == 0 {
			return nil, fmt.Errorf("0x1009 GetObject(0x%08x) returned 0 bytes", handle)
		}
		objData = getRes.Data
	} else {
		fetchMethod = "0x9431_GetPartialObject64"
		var off uint64
		for {
			lo := uint32(off & 0xffffffff)
			hi := uint32(off >> 32)
			pr, err := sess.Exec(ptpReadCmd(b, 0x9431, handle, lo, hi, partialChunk))
			if err != nil {
				return nil, fmt.Errorf("0x9431(0x%08x, off=0x%x) transport error: %w", handle, off, err)
			}
			if !pr.OK {
				return nil, fmt.Errorf("0x9431(0x%08x, off=0x%x) rejected: %s", handle, off, pr.String())
			}
			if len(pr.Data) == 0 {
				break
			}
			objData = append(objData, pr.Data...)
			off += uint64(len(pr.Data))
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "  0x9431 read %d B total\n", off)
			}
			if uint32(len(pr.Data)) < partialChunk {
				break
			}
		}
		// Pop the SDRAM FIFO head cleanly via 0x90C3 DeleteImagesInSdram(handle).
		delRes, delErr := sess.Exec(ptpNoDataCmd(b, 0x90c3, handle))
		if delErr != nil || !delRes.OK {
			return nil, fmt.Errorf("0x90C3 DeleteImagesInSdram(0x%08x) failed after 0x9431 read: err=%v %s",
				handle, delErr, delRes.String())
		}
		if len(objData) == 0 {
			return nil, fmt.Errorf("0x9431(0x%08x) returned 0 bytes", handle)
		}
	}

	hint, validTIFF := detectCapturedFormat(objData)
	return &SDRAMCaptureResult{
		CapturedAt:      time.Now().UTC().Format(time.RFC3339),
		ObjectHandle:    handle,
		ObjectHandleHex: fmt.Sprintf("0x%08x", handle),
		FetchMethod:     fetchMethod,
		ByteLen:         len(objData),
		FormatHint:      hint,
		ValidTIFFHeader: validTIFF,
		ElapsedMs:       float64(time.Since(t0).Microseconds()) / 1000.0,
		Data:            objData,
	}, nil
}
