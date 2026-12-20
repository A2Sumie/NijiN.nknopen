// SPDX-License-Identifier: Apache-2.0
// Bit-exact pure-Go port of the Nikon Z8 IMX609 DGO synthesis kernel
// (z8_dgo_neon.{h,c}), 140,752B ZDGO calibration blob codec, C1 rational
// 16->14-bit companding LUT builder, and 3:1 Bayer lattice projection.
package z8

import (
	"encoding/binary"
	"fmt"
	"math"
)

// Z8 DGO kernel ABI constants (matching z8_dgo_neon.h bit-for-bit).
const (
	DGOCalMagic         uint32 = 0x4F47445A // "ZDGO" LE
	DGOCalVersion       uint16 = 1
	DGOCalSize          int    = 140752
	DGOCRCBodyOffset    int    = 16
	DGOMaxCols          uint32 = 8280
	DGOMaxRows          uint32 = 5520
	DGOLUTNodes         int    = 4097
	DGORGGPhases        int    = 4
	DGOModeOff          uint8  = 0
	DGOModeCompand14B   uint8  = 1
	DGOModeLinear14B    uint8  = 2
	DGOModeLinear16BDbg uint8  = 3

	DGOOK             int = 0
	DGOErrNull        int = -1
	DGOErrFailsafeOff int = -2
	DGOErrBadCRC      int = -3
	DGOErrBadDim      int = -4

	dgoQ4Scale        int32  = 16
	dgoQ12Unity       int32  = 4096
	dgoQ15MinNorm     int32  = 16384
	dgoQ15MaxNorm     int32  = 32768
	dgoQ24Numerator   int32  = 16777216
	dgoMaxU16Code     int32  = 65535
	dgoMaxU14Code     int32  = 16383
	dgoOBMinQ4        int32  = 800 * 16
	dgoOBMaxQ4        int32  = 1200 * 16
	dgoOBOutMax       int32  = 2048
	dgoGainMinQ12     int32  = 4096
	dgoGainMaxQ12     int32  = 32768
	dgoPDAFGainMaxQ12 int32  = 12288
	dgoTLoMinADU      int32  = 2048
	dgoTLoMaxADU      int32  = 13500
	dgoTHiMaxADU      int32  = 15000
	dgoPDAFTLoMinADU  int32  = 1500
	dgoMinKneeSpanADU int32  = 256
	dgoVSLClampMinQ4  int32  = -512
	dgoVSLClampMaxQ4  int32  = 512
	dgoCRCPolyIEEE    uint32 = 0xEDB88320
)

// DGOCal mirrors packed z8_dgo_cal_t (140,752 bytes).
type DGOCal struct {
	Magic          uint32
	Version        uint16
	DGOMode        uint8
	PDAFRowPeriod  uint8
	PDAFRowPhase   uint8
	Reserved0      [3]uint8
	CRC32          uint32
	OBHCGQ4        [DGORGGPhases]int32
	OBLCGQ4        [DGORGGPhases]int32
	GainQ12        [DGORGGPhases]uint16
	PDAFHCGGainQ12 uint16
	PDAFLCGGainQ12 uint16
	TLoADU         int16
	THiADU         int16
	PDAFTLoADU     int16
	PDAFTHiADU     int16
	NormQ15        uint16
	OBOutADU       int16
	Compand16to14  [DGOLUTNodes]uint16
	Pad1           uint16
	VSLHCGQ4       [DGORGGPhases][DGOMaxCols]int16
	VSLLCGQ4       [DGORGGPhases][DGOMaxCols]int16
	ReservedTail   uint32
}

// DGOJob mirrors z8_dgo_job_t for safe host/mobile fusion execution.
type DGOJob struct {
	HCGIn    []uint16
	LCGIn    []uint16
	RawOut   []uint16
	Cal      *DGOCal
	Width    uint32
	Height   uint32
	StridePx uint32
	YOffset  uint32
}

// DGOCRC32IEEE computes tableless bitwise IEEE 802.3 CRC-32 matching z8_dgo_crc32_ieee.
func DGOCRC32IEEE(data []byte) uint32 {
	crc := ^uint32(0)
	for _, b := range data {
		crc ^= uint32(b)
		for bit := 0; bit < 8; bit++ {
			if (crc & 1) != 0 {
				crc = (crc >> 1) ^ dgoCRCPolyIEEE
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// BuildC1CompandLUT builds the paired 4097-node 16->14b C1 rational-sqrt LUT
// (exact 1:1 unity slope on [0 .. obOut+2048]) and its 16384-entry inverse curve.
func BuildC1CompandLUT(obOut int) (lut4097 [DGOLUTNodes]uint16, inv14to16 [16384]uint16) {
	knee := float64(obOut + 2048)
	spanX := 65535.0 - knee
	spanY := 16383.0 - knee
	s := 2.0*(spanX/spanY) - 1.0
	c := s*s - 1.0
	denom := math.Sqrt(1.0+c) - 1.0

	encPoint := func(x int) uint16 {
		if x > 65535 {
			x = 65535
		}
		xf := float64(x)
		if xf <= knee {
			return uint16(math.Round(xf))
		}
		t := (xf - knee) / spanX
		y := knee + spanY*(math.Sqrt(1.0+c*t)-1.0)/denom
		yi := math.Round(y)
		if yi < knee {
			yi = knee
		}
		if yi > 16383.0 {
			yi = 16383.0
		}
		return uint16(yi)
	}

	for i := 0; i < DGOLUTNodes; i++ {
		x := i * 16
		if x > 65535 {
			x = 65535
		}
		lut4097[i] = encPoint(x)
	}
	for q := 0; q < 16384; q++ {
		qf := float64(q)
		if qf <= knee {
			inv14to16[q] = uint16(q)
			continue
		}
		u := (qf - knee) / spanY
		tInv := (math.Pow(u*denom+1.0, 2.0) - 1.0) / c
		xr := math.Round(knee + spanX*tInv)
		if xr < 0 {
			xr = 0
		}
		if xr > 65535 {
			xr = 65535
		}
		inv14to16[q] = uint16(xr)
	}
	inv14to16[16383] = 65535
	return lut4097, inv14to16
}

// DefaultIMX609Cal constructs a valid nominal Z8 IMX609 DGOCal with valid IEEE CRC-32.
func DefaultIMX609Cal(mode uint8) *DGOCal {
	lut, _ := BuildC1CompandLUT(1008)
	cal := &DGOCal{
		Magic:          DGOCalMagic,
		Version:        DGOCalVersion,
		DGOMode:        mode,
		PDAFRowPeriod:  12,
		PDAFRowPhase:   5,
		OBHCGQ4:        [4]int32{1008 * 16, 1008 * 16, 1008 * 16, 1008 * 16},
		OBLCGQ4:        [4]int32{1008 * 16, 1008 * 16, 1008 * 16, 1008 * 16},
		GainQ12:        [4]uint16{25398, 25398, 25398, 25398}, // IMX609 nominal 6.2007x
		PDAFHCGGainQ12: 4096,
		PDAFLCGGainQ12: 4096,
		TLoADU:         10800,
		THiADU:         13200,
		PDAFTLoADU:     7200,
		PDAFTHiADU:     8800,
		NormQ15:        23850, // maps 14303 * 6.2007 -> 64527
		OBOutADU:       1008,
		Compand16to14:  lut,
	}
	cal.UpdateCRC()
	return cal
}

// PackCal serializes DGOCal into the exact 140,752-byte binary layout of z8_dgo_cal_t.
func (c *DGOCal) PackCal() []byte {
	buf := make([]byte, DGOCalSize)
	binary.LittleEndian.PutUint32(buf[0x0000:0x0004], c.Magic)
	binary.LittleEndian.PutUint16(buf[0x0004:0x0006], c.Version)
	buf[0x0006] = c.DGOMode
	buf[0x0007] = c.PDAFRowPeriod
	buf[0x0008] = c.PDAFRowPhase
	copy(buf[0x0009:0x000c], c.Reserved0[:])
	binary.LittleEndian.PutUint32(buf[0x000c:0x0010], c.CRC32)

	off := 0x0010
	for i := 0; i < DGORGGPhases; i++ {
		binary.LittleEndian.PutUint32(buf[off:off+4], uint32(c.OBHCGQ4[i]))
		off += 4
	}
	for i := 0; i < DGORGGPhases; i++ {
		binary.LittleEndian.PutUint32(buf[off:off+4], uint32(c.OBLCGQ4[i]))
		off += 4
	}
	for i := 0; i < DGORGGPhases; i++ {
		binary.LittleEndian.PutUint16(buf[off:off+2], c.GainQ12[i])
		off += 2
	}
	binary.LittleEndian.PutUint16(buf[off:off+2], c.PDAFHCGGainQ12)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], c.PDAFLCGGainQ12)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.TLoADU))
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.THiADU))
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.PDAFTLoADU))
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.PDAFTHiADU))
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], c.NormQ15)
	off += 2
	binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.OBOutADU))
	off += 2
	for i := 0; i < DGOLUTNodes; i++ {
		binary.LittleEndian.PutUint16(buf[off:off+2], c.Compand16to14[i])
		off += 2
	}
	binary.LittleEndian.PutUint16(buf[off:off+2], c.Pad1)
	off += 2
	for r := 0; r < DGORGGPhases; r++ {
		for col := 0; col < int(DGOMaxCols); col++ {
			binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.VSLHCGQ4[r][col]))
			off += 2
		}
	}
	for r := 0; r < DGORGGPhases; r++ {
		for col := 0; col < int(DGOMaxCols); col++ {
			binary.LittleEndian.PutUint16(buf[off:off+2], uint16(c.VSLLCGQ4[r][col]))
			off += 2
		}
	}
	binary.LittleEndian.PutUint32(buf[off:off+4], c.ReservedTail)
	return buf
}

// ComputeBodyCRC returns the IEEE CRC-32 over bytes [0x10 .. 140752) of z8_dgo_cal_t.
func (c *DGOCal) ComputeBodyCRC() uint32 {
	raw := c.PackCal()
	return DGOCRC32IEEE(raw[DGOCRCBodyOffset:])
}

// UpdateCRC recalculates and stores c.CRC32.
func (c *DGOCal) UpdateCRC() uint32 {
	c.CRC32 = c.ComputeBodyCRC()
	return c.CRC32
}

// UnpackDGOCal decodes a 140,752-byte z8_dgo_cal_t binary blob.
func UnpackDGOCal(buf []byte) (*DGOCal, error) {
	if len(buf) != DGOCalSize {
		return nil, fmt.Errorf("invalid ZDGO cal size %dB (want %dB)", len(buf), DGOCalSize)
	}
	c := &DGOCal{
		Magic:         binary.LittleEndian.Uint32(buf[0x0000:0x0004]),
		Version:       binary.LittleEndian.Uint16(buf[0x0004:0x0006]),
		DGOMode:       buf[0x0006],
		PDAFRowPeriod: buf[0x0007],
		PDAFRowPhase:  buf[0x0008],
		CRC32:         binary.LittleEndian.Uint32(buf[0x000c:0x0010]),
	}
	copy(c.Reserved0[:], buf[0x0009:0x000c])
	off := 0x0010
	for i := 0; i < DGORGGPhases; i++ {
		c.OBHCGQ4[i] = int32(binary.LittleEndian.Uint32(buf[off : off+4]))
		off += 4
	}
	for i := 0; i < DGORGGPhases; i++ {
		c.OBLCGQ4[i] = int32(binary.LittleEndian.Uint32(buf[off : off+4]))
		off += 4
	}
	for i := 0; i < DGORGGPhases; i++ {
		c.GainQ12[i] = binary.LittleEndian.Uint16(buf[off : off+2])
		off += 2
	}
	c.PDAFHCGGainQ12 = binary.LittleEndian.Uint16(buf[off : off+2])
	off += 2
	c.PDAFLCGGainQ12 = binary.LittleEndian.Uint16(buf[off : off+2])
	off += 2
	c.TLoADU = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
	off += 2
	c.THiADU = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
	off += 2
	c.PDAFTLoADU = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
	off += 2
	c.PDAFTHiADU = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
	off += 2
	c.NormQ15 = binary.LittleEndian.Uint16(buf[off : off+2])
	off += 2
	c.OBOutADU = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
	off += 2
	for i := 0; i < DGOLUTNodes; i++ {
		c.Compand16to14[i] = binary.LittleEndian.Uint16(buf[off : off+2])
		off += 2
	}
	c.Pad1 = binary.LittleEndian.Uint16(buf[off : off+2])
	off += 2
	for r := 0; r < DGORGGPhases; r++ {
		for col := 0; col < int(DGOMaxCols); col++ {
			c.VSLHCGQ4[r][col] = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
			off += 2
		}
	}
	for r := 0; r < DGORGGPhases; r++ {
		for col := 0; col < int(DGOMaxCols); col++ {
			c.VSLLCGQ4[r][col] = int16(binary.LittleEndian.Uint16(buf[off : off+2]))
			off += 2
		}
	}
	c.ReservedTail = binary.LittleEndian.Uint32(buf[off : off+4])
	return c, nil
}

// ProjectCal3to1 projects a full-resolution (8280x5520) DGOCal onto a 3:1
// subsampled Bayer lattice main[dy::3, dx::3] (2760x1840) for dy,dx in {0,1,2}.
// Exact PDAF rule: (3*k + dy) % 12 == 5 has solution ONLY for dy == 2 -> (period=4, phase=1).
func ProjectCal3to1(full *DGOCal, dy, dx int, width uint32) (*DGOCal, error) {
	if dy < 0 || dy > 2 || dx < 0 || dx > 2 {
		return nil, fmt.Errorf("3:1 lattice phase (dy=%d, dx=%d) must be in 0..2", dy, dx)
	}
	if width == 0 || uint32(dx)+3*(width-1) >= DGOMaxCols {
		return nil, fmt.Errorf("projected width %d exceeds full sensor width %d at dx=%d", width, DGOMaxCols, dx)
	}
	out := *full
	chFlip := ((dy & 1) << 1) | (dx & 1)
	for ch := 0; ch < DGORGGPhases; ch++ {
		srcCh := ch ^ chFlip
		out.OBHCGQ4[ch] = full.OBHCGQ4[srcCh]
		out.OBLCGQ4[ch] = full.OBLCGQ4[srcCh]
		out.GainQ12[ch] = full.GainQ12[srcCh]
	}
	out.VSLHCGQ4 = [DGORGGPhases][DGOMaxCols]int16{}
	out.VSLLCGQ4 = [DGORGGPhases][DGOMaxCols]int16{}
	for r := 0; r < 4; r++ {
		srcR := (3*r + dy) & 3
		for col := uint32(0); col < width; col++ {
			srcCol := uint32(dx) + 3*col
			out.VSLHCGQ4[r][col] = full.VSLHCGQ4[srcR][srcCol]
			out.VSLLCGQ4[r][col] = full.VSLLCGQ4[srcR][srcCol]
		}
	}
	if full.PDAFRowPeriod == 12 && full.PDAFRowPhase == 5 && dy == 2 {
		out.PDAFRowPeriod = 4
		out.PDAFRowPhase = 1
	} else {
		out.PDAFRowPeriod = 0
		out.PDAFRowPhase = 0
	}
	out.UpdateCRC()
	return &out, nil
}

// ScaleAux12To14 left-shifts a 12-bit auxiliary plane (black ~252) into the
// 14-bit fusion domain (black ~1008) before calling DGOFuseFrame.
func ScaleAux12To14(src []uint16) []uint16 {
	dst := make([]uint16, len(src))
	for i, v := range src {
		s := uint32(v) << 2
		if s > 65535 {
			s = 65535
		}
		dst[i] = uint16(s)
	}
	return dst
}

func clampI32(val, low, high int32) int32 {
	if val < low {
		return low
	}
	if val > high {
		return high
	}
	return val
}

// shrRoundS64 matches z8_dgo_neon.c shr_round_s64 & ARMv8 vshrq_n_s64(val+half, shift) bit-for-bit.
func shrRoundS64(val int64, shift uint) int32 {
	half := uint64(1) << (shift - 1)
	bias := uint64(1) << 52
	shifted := (uint64(val) + half + bias) >> shift
	biasOut := uint64(1) << (52 - shift)
	return int32(shifted - biasOut)
}

func compandLookup16to14(lut *[DGOLUTNodes]uint16, lin16 int32) uint16 {
	code := uint32(clampI32(lin16, 0, dgoMaxU16Code))
	idx := code >> 4
	frac := code & 15
	node0 := uint32(lut[idx])
	node1 := uint32(lut[idx+1])
	interp := node0 + ((((node1 - node0) * frac) + 8) >> 4)
	if interp > uint32(dgoMaxU14Code) {
		interp = uint32(dgoMaxU14Code)
	}
	return uint16(interp)
}

// DGOFuseFrame executes the exact Z8 DGO synthesis kernel (0-LSB identical to
// z8_dgo_neon.c NEON + scalar tail across all 3 modes and all fail-closed checks).
func DGOFuseFrame(job *DGOJob) int {
	if job == nil || job.HCGIn == nil || job.LCGIn == nil || job.RawOut == nil || job.Cal == nil {
		return DGOErrNull
	}
	cal := job.Cal
	if cal.Magic != DGOCalMagic || cal.Version != DGOCalVersion {
		return DGOErrFailsafeOff
	}
	if cal.DGOMode == DGOModeOff || cal.DGOMode > DGOModeLinear16BDbg {
		return DGOErrFailsafeOff
	}
	if job.Width == 0 || job.Width > DGOMaxCols || job.Height == 0 ||
		job.YOffset >= DGOMaxRows || job.Height > DGOMaxRows-job.YOffset ||
		job.StridePx < job.Width {
		return DGOErrBadDim
	}
	minSamples := int(job.Height-1)*int(job.StridePx) + int(job.Width)
	if len(job.HCGIn) < minSamples || len(job.LCGIn) < minSamples || len(job.RawOut) < minSamples {
		return DGOErrBadDim
	}
	if cal.ComputeBodyCRC() != cal.CRC32 {
		return DGOErrBadCRC
	}

	var obH, obL, gainQ12 [4]int32
	for ch := 0; ch < 4; ch++ {
		obH[ch] = clampI32(cal.OBHCGQ4[ch], dgoOBMinQ4, dgoOBMaxQ4)
		obL[ch] = clampI32(cal.OBLCGQ4[ch], dgoOBMinQ4, dgoOBMaxQ4)
		gainQ12[ch] = clampI32(int32(cal.GainQ12[ch]), dgoGainMinQ12, dgoGainMaxQ12)
	}
	tLoADU := clampI32(int32(cal.TLoADU), dgoTLoMinADU, dgoTLoMaxADU)
	tHiADU := clampI32(int32(cal.THiADU), tLoADU+dgoMinKneeSpanADU, dgoTHiMaxADU)
	tLoQ4 := tLoADU * dgoQ4Scale
	invSpanQ24 := dgoQ24Numerator / (tHiADU - tLoADU)

	ptLoADU := clampI32(int32(cal.PDAFTLoADU), dgoPDAFTLoMinADU, tLoADU)
	ptHiADU := clampI32(int32(cal.PDAFTHiADU), ptLoADU+dgoMinKneeSpanADU, tHiADU)
	ptLoQ4 := ptLoADU * dgoQ4Scale
	pInvSpanQ24 := dgoQ24Numerator / (ptHiADU - ptLoADU)

	pdafHGain := clampI32(int32(cal.PDAFHCGGainQ12), dgoGainMinQ12, dgoPDAFGainMaxQ12)
	pdafLGain := clampI32(int32(cal.PDAFLCGGainQ12), dgoGainMinQ12, dgoPDAFGainMaxQ12)
	normQ15 := clampI32(int32(cal.NormQ15), dgoQ15MinNorm, dgoQ15MaxNorm)
	obOut := clampI32(int32(cal.OBOutADU), 0, dgoOBOutMax)
	mode := cal.DGOMode
	pdafPeriod := uint32(cal.PDAFRowPeriod)
	pdafPhase := uint32(cal.PDAFRowPhase)

	for row := uint32(0); row < job.Height; row++ {
		absRow := job.YOffset + row
		rowMod4 := absRow & 3
		byBase := (absRow & 1) * 2
		isPDAF := pdafPeriod != 0 && (absRow%pdafPeriod) == pdafPhase
		rowOff := int(row) * int(job.StridePx)

		hRow := job.HCGIn[rowOff : rowOff+int(job.Width)]
		lRow := job.LCGIn[rowOff : rowOff+int(job.Width)]
		outRow := job.RawOut[rowOff : rowOff+int(job.Width)]
		vhRow := &cal.VSLHCGQ4[rowMod4]
		vlRow := &cal.VSLLCGQ4[rowMod4]

		for col := uint32(0); col < job.Width; col++ {
			chanIdx := byBase + (col & 1)
			vslH := clampI32(int32(vhRow[col]), dgoVSLClampMinQ4, dgoVSLClampMaxQ4)
			vslL := clampI32(int32(vlRow[col]), dgoVSLClampMinQ4, dgoVSLClampMaxQ4)
			hQ4 := int32(hRow[col])*dgoQ4Scale - obH[chanIdx] - vslH
			lQ4 := int32(lRow[col])*dgoQ4Scale - obL[chanIdx] - vslL

			curTLo := tLoQ4
			curInv := invSpanQ24
			if isPDAF && (col&1) != 0 {
				hQ4 = shrRoundS64(int64(hQ4)*int64(pdafHGain), 12)
				lQ4 = shrRoundS64(int64(lQ4)*int64(pdafLGain), 12)
				curTLo = ptLoQ4
				curInv = pInvSpanQ24
			}

			lScaled := shrRoundS64(int64(lQ4)*int64(gainQ12[chanIdx]), 12)
			deltaQ4 := int32(0)
			if hQ4 > curTLo {
				deltaQ4 = hQ4 - curTLo
			}
			wQ12 := clampI32(shrRoundS64(int64(deltaQ4)*int64(curInv), 16), 0, dgoQ12Unity)
			mergedQ4 := hQ4 + shrRoundS64(int64(lScaled-hQ4)*int64(wQ12), 12)
			lin16 := clampI32(shrRoundS64(int64(mergedQ4)*int64(normQ15), 19)+obOut, 0, dgoMaxU16Code)

			switch mode {
			case DGOModeCompand14B:
				outRow[col] = compandLookup16to14(&cal.Compand16to14, lin16)
			case DGOModeLinear14B:
				scaled14 := shrRoundS64(int64(lin16-obOut), 2) + obOut
				outRow[col] = uint16(clampI32(scaled14, 0, dgoMaxU14Code))
			default:
				outRow[col] = uint16(lin16)
			}
		}
	}
	return DGOOK
}
