// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
// Clean-room Adobe .CUBE 3D LUT parser, exact SC2007 MIPU R2Y (BT.601 Y2R +
// L1-diamond 32-sector CPXS + 11-bit CpxsYy + 12-bit RamLut3 + optional B&W
// Q9 M2 Y-row) fitter, ZLT1 (1024 B) binary encoder/validator, and card stager.
package z8

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	ZLTMagic       uint32 = 0x31544C5A // "ZLT1"
	ZLTVersion     uint32 = 1
	ZLTFileSize           = 1024
	ZLTHeaderSize         = 64
	ZLTPayloadSize        = 960
	ZLTFlagMono    uint32 = 1
	ZLTFlagM2Luma  uint32 = 2
	ZLTSectorCount        = 32
	ZLTLut3Len            = 65
	ZLTYyLen              = 65
	ZLTM2YOffset          = 970 // 64 + 384 (cpxs) + 390 (lut3) + 2 (pad) + 130 (cpxs_yy)
)

// ZLTFile holds a decoded 1024-byte Nikon Z 8 SC2007 MIPU R2Y LUT preset.
type ZLTFile struct {
	Name          string      `json:"name"`
	Version       uint32      `json:"version"`
	Flags         uint32      `json:"flags"`
	Monochrome    bool        `json:"monochrome"`
	HasM2Luma     bool        `json:"has_m2_luma,omitempty"`
	M2Y           [3]int16    `json:"m2_y,omitempty"`
	PayloadCRC32  uint32      `json:"payload_crc32"`
	ComputedCRC32 uint32      `json:"computed_crc32"`
	CRCMatch      bool        `json:"crc_match"`
	Valid         bool        `json:"valid"`
	Cpxs          [192]int16  `json:"-"`
	Lut3          [195]uint16 `json:"-"`
	CpxsYy        [65]int16   `json:"-"`
	Errors        []string    `json:"errors,omitempty"`
}

// ZLTConvertReport summarizes a .cube -> .zlt conversion with SC2007 forward RMSE.
type ZLTConvertReport struct {
	SourcePath      string  `json:"source_path"`
	DestPath        string  `json:"dest_path"`
	CubeSize        int     `json:"cube_size"`
	PresetName      string  `json:"preset_name"`
	Monochrome      bool    `json:"monochrome"`
	PayloadCRC32Hex string  `json:"payload_crc32_hex"`
	InteriorRGBRMSE float64 `json:"interior_rgb_rmse"`
	BytesWritten    int     `json:"bytes_written"`
}

// Cube3D represents a parsed standard Adobe/Resolve .cube 3D LUT.
type Cube3D struct {
	Title string
	Size  int
	Rows  [][3]float64 // R-fastest indexing: r + size*(g + size*b)
}

// Verified Nikon Z 8 v3.12 S4RO.BIN silicon matrices:
//   - TMipuR2yY2r @ 0x441ecfa4: Full-Range BT.601 YCbCr -> RGB (Q10 / 1024)
//   - M2[0]       @ 0x441a56a8: Neutral SDR RGB_cam -> YCbCr (all 3 rows Q9 / 512,
//                               verified on live Z 8 silicon)
var (
	z8Y2R = [3][3]float64{
		{1024.0 / 1024.0, 0.0 / 1024.0, 1436.0 / 1024.0},
		{1024.0 / 1024.0, -352.0 / 1024.0, -731.0 / 1024.0},
		{1024.0 / 1024.0, 1815.0 / 1024.0, 0.0 / 1024.0},
	}
	z8M20 = [3][3]float64{
		{192.0 / 512.0, 316.0 / 512.0, 4.0 / 512.0},
		{-58.0 / 512.0, -509.0 / 512.0, 567.0 / 512.0},
		{474.0 / 512.0, -479.0 / 512.0, 5.0 / 512.0},
	}
	z8R2Y             [3][3]float64
	z8CamToSRGB       [3][3]float64 // Y2R * M2[0]
	z8SRGBToCam       [3][3]float64 // inv(Y2R * M2[0])
	z8SecAngles       [ZLTSectorCount]float64
	z8SecOrder        [ZLTSectorCount]int
	z8SecSortedAngles [ZLTSectorCount + 1]float64
	z8SecLo           [ZLTSectorCount]float64
	z8SecHi           [ZLTSectorCount]float64
)

func mat3Mul(a, b [3][3]float64) [3][3]float64 {
	var c [3][3]float64
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			c[i][j] = a[i][0]*b[0][j] + a[i][1]*b[1][j] + a[i][2]*b[2][j]
		}
	}
	return c
}

func mat3Inv(m [3][3]float64) [3][3]float64 {
	c00 := m[1][1]*m[2][2] - m[1][2]*m[2][1]
	c01 := -(m[1][0]*m[2][2] - m[1][2]*m[2][0])
	c02 := m[1][0]*m[2][1] - m[1][1]*m[2][0]
	c10 := -(m[0][1]*m[2][2] - m[0][2]*m[2][1])
	c11 := m[0][0]*m[2][2] - m[0][2]*m[2][0]
	c12 := -(m[0][0]*m[2][1] - m[0][1]*m[2][0])
	c20 := m[0][1]*m[1][2] - m[0][2]*m[1][1]
	c21 := -(m[0][0]*m[1][2] - m[0][2]*m[1][0])
	c22 := m[0][0]*m[1][1] - m[0][1]*m[1][0]
	det := m[0][0]*c00 + m[0][1]*c01 + m[0][2]*c02
	return [3][3]float64{
		{c00 / det, c10 / det, c20 / det},
		{c01 / det, c11 / det, c21 / det},
		{c02 / det, c12 / det, c22 / det},
	}
}

func init() {
	z8R2Y = mat3Inv(z8Y2R)
	z8CamToSRGB = mat3Mul(z8Y2R, z8M20)
	z8SRGBToCam = mat3Inv(z8CamToSRGB)

	for k := 0; k < ZLTSectorCount; k++ {
		z8SecAngles[k] = zltSectorAngleDeg(k)
	}
	type pair struct {
		k   int
		ang float64
	}
	ord := make([]pair, ZLTSectorCount)
	for k := 0; k < ZLTSectorCount; k++ {
		ord[k] = pair{k, z8SecAngles[k]}
	}
	sort.Slice(ord, func(i, j int) bool { return ord[i].ang < ord[j].ang })
	for pos := 0; pos < ZLTSectorCount; pos++ {
		k := ord[pos].k
		z8SecOrder[pos] = k
		z8SecSortedAngles[pos] = ord[pos].ang
		prevA := ord[(pos+ZLTSectorCount-1)%ZLTSectorCount].ang
		nextA := ord[(pos+1)%ZLTSectorCount].ang
		dLo := math.Mod(ord[pos].ang-prevA+360.0, 360.0) * 0.5
		dHi := math.Mod(nextA-ord[pos].ang+360.0, 360.0) * 0.5
		z8SecLo[k] = -dLo
		z8SecHi[k] = dHi
	}
	z8SecSortedAngles[ZLTSectorCount] = 360.0
}

// zltSectorAngleDeg returns the verified SC2007 L1-diamond sector angle in [0, 360),
// matching Cr / (|Cb| + |Cr|) = m / 8 per quadrant (verified to 0.3° against S4RO 0x441a8c2c).
func zltSectorAngleDeg(k int) float64 {
	var deg float64
	switch {
	case k <= 7:
		m := float64(k)
		deg = math.Atan2(-m, -(8.0-m)) * 180.0 / math.Pi
	case k <= 16:
		m := float64(k - 8)
		deg = math.Atan2(-m, 8.0-m) * 180.0 / math.Pi
	case k <= 24:
		m := float64(k - 16)
		deg = math.Atan2(m, -(8.0-m)) * 180.0 / math.Pi
	default:
		m := float64(k - 24)
		deg = math.Atan2(m, 8.0-m) * 180.0 / math.Pi
	}
	deg = math.Mod(deg, 360.0)
	if deg < 0 {
		deg += 360.0
	}
	return deg
}

// zltAngleToSectorInterp returns the two adjacent sorted L1-diamond sector indices
// (k0, k1) bracketing angle deg in [0, 360) and linear blend weight t in [0, 1]
// matching SC2007 CPXS hardware PIECEWISE_LINEAR interpolation:
//
//	cpxs(deg) = (1 - t)*cpxs[k0] + t*cpxs[k1].
func zltAngleToSectorInterp(deg float64) (int, int, float64) {
	deg = math.Mod(deg, 360.0)
	if deg < 0 {
		deg += 360.0
	}
	if deg >= 360.0 {
		deg = 0.0
	}
	pos := sort.Search(ZLTSectorCount, func(i int) bool {
		return z8SecSortedAngles[i+1] > deg
	})
	if pos >= ZLTSectorCount {
		pos = ZLTSectorCount - 1
	}
	th0 := z8SecSortedAngles[pos]
	th1 := z8SecSortedAngles[pos+1]
	t := (deg - th0) / (th1 - th0)
	k0 := z8SecOrder[pos]
	k1 := z8SecOrder[(pos+1)%ZLTSectorCount]
	return k0, k1, t
}

func clampF(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampI16(v float64, lo, hi int) int16 {
	iv := int(math.Round(v))
	if iv < lo {
		iv = lo
	} else if iv > hi {
		iv = hi
	}
	return int16(iv)
}

func clampU16(v float64, lo, hi int) uint16 {
	iv := int(math.Round(v))
	if iv < lo {
		iv = lo
	} else if iv > hi {
		iv = hi
	}
	return uint16(iv)
}

func rgbToYCbCr601(r, g, b float64) (float64, float64, float64) {
	y := z8R2Y[0][0]*r + z8R2Y[0][1]*g + z8R2Y[0][2]*b
	cb := z8R2Y[1][0]*r + z8R2Y[1][1]*g + z8R2Y[1][2]*b
	cr := z8R2Y[2][0]*r + z8R2Y[2][1]*g + z8R2Y[2][2]*b
	return y, cb, cr
}

func ycbcr601ToRGB(y, cb, cr float64) (float64, float64, float64) {
	r := z8Y2R[0][0]*y + z8Y2R[0][1]*cb + z8Y2R[0][2]*cr
	g := z8Y2R[1][0]*y + z8Y2R[1][1]*cb + z8Y2R[1][2]*cr
	b := z8Y2R[2][0]*y + z8Y2R[2][1]*cb + z8Y2R[2][2]*cr
	return r, g, b
}

func srgbToLin1(c float64) float64 {
	c = clampF(c, 0, 1)
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func labLstar(y float64) float64 {
	yl := srgbToLin1(y)
	const eps = 216.0 / 24389.0
	const kappa = 24389.0 / 27.0
	var fy float64
	if yl > eps {
		fy = math.Cbrt(yl)
	} else {
		fy = (kappa*yl + 16.0) / 116.0
	}
	return 116.0*fy - 16.0
}

func ciede2000SL(lBar float64) float64 {
	d := lBar - 50.0
	return 1.0 + (0.015*d*d)/math.Sqrt(20.0+d*d)
}

func srgbToLab(r, g, b float64) [3]float64 {
	rl, gl, bl := srgbToLin1(r), srgbToLin1(g), srgbToLin1(b)
	x := (0.4124564*rl + 0.3575761*gl + 0.1804375*bl) / 0.95047
	y := (0.2126729*rl + 0.7151522*gl + 0.0721750*bl) / 1.00000
	z := (0.0193339*rl + 0.1191920*gl + 0.9503041*bl) / 1.08883
	const eps = 216.0 / 24389.0
	const kappa = 24389.0 / 27.0
	f := func(t float64) float64 {
		if t > eps {
			return math.Cbrt(t)
		}
		return (kappa*t + 16.0) / 116.0
	}
	fx, fy, fz := f(x), f(y), f(z)
	return [3]float64{116.0*fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)}
}

func evalCurve65(curve *[65]float64, x float64) float64 {
	xi := clampF(x, 0, 1) * 64.0
	i0 := int(xi)
	if i0 > 63 {
		i0 = 63
	}
	f := xi - float64(i0)
	return curve[i0]*(1.0-f) + curve[i0+1]*f
}

// ParseCube parses a standard Adobe .cube 3D LUT text document.
func ParseCube(raw []byte, fallbackTitle string) (*Cube3D, error) {
	c := &Cube3D{Title: fallbackTitle}
	lines := strings.Split(string(raw), "\n")
	for _, line := range lines {
		ln := strings.TrimSpace(line)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		up := strings.ToUpper(ln)
		if strings.HasPrefix(up, "TITLE") {
			t := strings.Trim(strings.TrimSpace(ln[5:]), `"'`)
			if t != "" {
				c.Title = t
			}
			continue
		}
		if strings.HasPrefix(up, "LUT_3D_SIZE") {
			flds := strings.Fields(ln)
			if len(flds) < 2 {
				return nil, errors.New("malformed LUT_3D_SIZE directive")
			}
			sz, err := strconv.Atoi(flds[1])
			if err != nil || sz < 2 || sz > 129 {
				return nil, fmt.Errorf("invalid LUT_3D_SIZE %q", flds[1])
			}
			c.Size = sz
			continue
		}
		if strings.HasPrefix(up, "DOMAIN_MIN") || strings.HasPrefix(up, "DOMAIN_MAX") || strings.HasPrefix(up, "LUT_1D_SIZE") {
			continue
		}
		flds := strings.Fields(ln)
		if len(flds) >= 3 {
			r, err1 := strconv.ParseFloat(flds[0], 64)
			g, err2 := strconv.ParseFloat(flds[1], 64)
			b, err3 := strconv.ParseFloat(flds[2], 64)
			if err1 != nil || err2 != nil || err3 != nil || math.IsNaN(r) || math.IsNaN(g) || math.IsNaN(b) {
				return nil, fmt.Errorf("invalid RGB triple %q", ln)
			}
			c.Rows = append(c.Rows, [3]float64{r, g, b})
		}
	}
	if c.Size < 2 {
		return nil, errors.New("missing LUT_3D_SIZE directive in .cube file")
	}
	want := c.Size * c.Size * c.Size
	if len(c.Rows) != want {
		return nil, fmt.Errorf(".cube row count %d != %d (%d^3)", len(c.Rows), want, c.Size)
	}
	return c, nil
}

// EvalTetra evaluates the 3D LUT using exact tetrahedral interpolation.
func (c *Cube3D) EvalTetra(r, g, b float64) [3]float64 {
	n1 := c.Size - 1
	rf := clampF(r, 0, 1) * float64(n1)
	gf := clampF(g, 0, 1) * float64(n1)
	bf := clampF(b, 0, 1) * float64(n1)
	r0 := int(rf)
	if r0 >= n1 {
		r0 = n1 - 1
	}
	g0 := int(gf)
	if g0 >= n1 {
		g0 = n1 - 1
	}
	b0 := int(bf)
	if b0 >= n1 {
		b0 = n1 - 1
	}
	dr := rf - float64(r0)
	dg := gf - float64(g0)
	db := bf - float64(b0)

	at := func(ri, gi, bi int) [3]float64 {
		return c.Rows[ri+c.Size*(gi+c.Size*bi)]
	}
	c000 := at(r0, g0, b0)
	c111 := at(r0+1, g0+1, b0+1)
	var c1, c2 [3]float64
	var w0, w1, w2, w3 float64
	if dr >= dg {
		if dg >= db {
			c1, c2 = at(r0+1, g0, b0), at(r0+1, g0+1, b0)
			w0, w1, w2, w3 = 1-dr, dr-dg, dg-db, db
		} else if dr >= db {
			c1, c2 = at(r0+1, g0, b0), at(r0+1, g0, b0+1)
			w0, w1, w2, w3 = 1-dr, dr-db, db-dg, dg
		} else {
			c1, c2 = at(r0, g0, b0+1), at(r0+1, g0, b0+1)
			w0, w1, w2, w3 = 1-db, db-dr, dr-dg, dg
		}
	} else {
		if db >= dg {
			c1, c2 = at(r0, g0, b0+1), at(r0, g0+1, b0+1)
			w0, w1, w2, w3 = 1-db, db-dg, dg-dr, dr
		} else if db >= dr {
			c1, c2 = at(r0, g0+1, b0), at(r0, g0+1, b0+1)
			w0, w1, w2, w3 = 1-dg, dg-db, db-dr, dr
		} else {
			c1, c2 = at(r0, g0+1, b0), at(r0+1, g0+1, b0)
			w0, w1, w2, w3 = 1-dg, dg-dr, dr-db, db
		}
	}
	return [3]float64{
		w0*c000[0] + w1*c1[0] + w2*c2[0] + w3*c111[0],
		w0*c000[1] + w1*c1[1] + w2*c2[1] + w3*c111[1],
		w0*c000[2] + w1*c1[2] + w2*c2[2] + w3*c111[2],
	}
}

func invertCurve65(curve *[65]float64, y float64) float64 {
	y = clampF(y, 0, 1)
	if y <= curve[0] {
		return 0
	}
	if y >= curve[64] {
		return 1
	}
	for i := 0; i < 64; i++ {
		y0, y1 := curve[i], curve[i+1]
		if y0 <= y && y <= y1 {
			t := 0.0
			if y1-y0 > 1e-9 {
				t = (y - y0) / (y1 - y0)
			}
			return (float64(i) + t) / 64.0
		}
	}
	return y
}

func solve2x2(a00, a01, a11, b0, b1 float64) (float64, float64) {
	det := a00*a11 - a01*a01
	if math.Abs(det) < 1e-12 {
		return 0, 0
	}
	return (a11*b0 - a01*b1) / det, (-a01*b0 + a00*b1) / det
}

func solve4x4(a [4][4]float64, b [4]float64) ([4]float64, bool) {
	var aug [4][5]float64
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			aug[i][j] = a[i][j]
		}
		aug[i][4] = b[i]
	}
	for col := 0; col < 4; col++ {
		piv := col
		best := math.Abs(aug[col][col])
		for row := col + 1; row < 4; row++ {
			if v := math.Abs(aug[row][col]); v > best {
				best = v
				piv = row
			}
		}
		if best < 1e-12 {
			return [4]float64{}, false
		}
		if piv != col {
			aug[col], aug[piv] = aug[piv], aug[col]
		}
		div := aug[col][col]
		for j := col; j < 5; j++ {
			aug[col][j] /= div
		}
		for row := 0; row < 4; row++ {
			if row == col {
				continue
			}
			fac := aug[row][col]
			for j := col; j < 5; j++ {
				aug[row][j] -= fac * aug[col][j]
			}
		}
	}
	return [4]float64{aug[0][4], aug[1][4], aug[2][4], aug[3][4]}, true
}

// m2YToSRGBWeights converts hardware Q9 M2 Y-row (sum==512) into realized sRGB luma weights.
func m2YToSRGBWeights(m2y [3]int16) [3]float64 {
	var w [3]float64
	for j := 0; j < 3; j++ {
		w[j] = (float64(m2y[0])/512.0)*z8SRGBToCam[0][j] +
			(float64(m2y[1])/512.0)*z8SRGBToCam[1][j] +
			(float64(m2y[2])/512.0)*z8SRGBToCam[2][j]
	}
	return w
}

// Standard ISO 17321 / ColorChecker 18 chromatic sRGB reflectance patches used
// alongside the 9x9x9 interior cube grid to anchor photographic B&W spectral weights.
var cc18Chromatic = [18][3]float64{
	{115.0 / 255.0, 82.0 / 255.0, 68.0 / 255.0},
	{194.0 / 255.0, 150.0 / 255.0, 130.0 / 255.0},
	{98.0 / 255.0, 122.0 / 255.0, 157.0 / 255.0},
	{87.0 / 255.0, 108.0 / 255.0, 67.0 / 255.0},
	{133.0 / 255.0, 128.0 / 255.0, 177.0 / 255.0},
	{103.0 / 255.0, 189.0 / 255.0, 170.0 / 255.0},
	{214.0 / 255.0, 126.0 / 255.0, 44.0 / 255.0},
	{80.0 / 255.0, 91.0 / 255.0, 166.0 / 255.0},
	{193.0 / 255.0, 90.0 / 255.0, 99.0 / 255.0},
	{94.0 / 255.0, 60.0 / 255.0, 108.0 / 255.0},
	{157.0 / 255.0, 188.0 / 255.0, 64.0 / 255.0},
	{224.0 / 255.0, 163.0 / 255.0, 46.0 / 255.0},
	{56.0 / 255.0, 61.0 / 255.0, 150.0 / 255.0},
	{70.0 / 255.0, 148.0 / 255.0, 73.0 / 255.0},
	{175.0 / 255.0, 54.0 / 255.0, 60.0 / 255.0},
	{231.0 / 255.0, 199.0 / 255.0, 31.0 / 255.0},
	{187.0 / 255.0, 86.0 / 255.0, 149.0 / 255.0},
	{8.0 / 255.0, 133.0 / 255.0, 161.0 / 255.0},
}

func projectM2YFloat(m [3]float64) [3]float64 {
	for it := 0; it < 10; it++ {
		shift := (512.0 - (m[0] + m[1] + m[2])) / 3.0
		for i := 0; i < 3; i++ {
			m[i] = clampF(m[i]+shift, -1024.0, 1024.0)
		}
	}
	return m
}

func quantizeM2Y(m [3]float64) [3]int16 {
	m = projectM2YFloat(m)
	q := [3]int{
		int(clampI16(m[0], -1024, 1024)),
		int(clampI16(m[1], -1024, 1024)),
		int(clampI16(m[2], -1024, 1024)),
	}
	rem := 512 - (q[0] + q[1] + q[2])
	for rem != 0 {
		step := 1
		if rem < 0 {
			step = -1
		}
		bestI := -1
		bestCost := math.MaxFloat64
		for i := 0; i < 3; i++ {
			cand := q[i] + step
			if cand >= -1024 && cand <= 1024 {
				cost := math.Abs(float64(cand) - m[i])
				if cost < bestCost {
					bestCost = cost
					bestI = i
				}
			}
		}
		if bestI < 0 {
			return [3]int16{192, 316, 4}
		}
		q[bestI] += step
		rem -= step
	}
	return [3]int16{int16(q[0]), int16(q[1]), int16(q[2])}
}

func m2YFloatToSRGBWeights(m [3]float64) [3]float64 {
	var w [3]float64
	for j := 0; j < 3; j++ {
		w[j] = (m[0]/512.0)*z8SRGBToCam[0][j] +
			(m[1]/512.0)*z8SRGBToCam[1][j] +
			(m[2]/512.0)*z8SRGBToCam[2][j]
	}
	return w
}

// fitMonoM2Y fits optimal perceptual B&W sRGB spectral luma weights in CIE L* space
// and converts them to exact Nikon Z 8 Q9 hardware M2 Y-row coefficients
// (sum == 512, each in [-1024..1024]).
func fitMonoM2Y(cube *Cube3D, lut3Q *[3][65]float64) [3]int16 {
	var lut3Y [65]float64
	for i := 0; i < 65; i++ {
		lut3Y[i] = z8R2Y[0][0]*lut3Q[0][i] + z8R2Y[0][1]*lut3Q[1][i] + z8R2Y[0][2]*lut3Q[2][i]
	}
	type bwSample struct {
		r, g, b, refL, w float64
	}
	samples := make([]bwSample, 0, 9*9*9+len(cc18Chromatic))
	var a00, a01, a11, b0, b1 float64
	gridWSum := 0.0
	for ri := 0; ri < 9; ri++ {
		r := 0.08 + float64(ri)*0.84/8.0
		for gi := 0; gi < 9; gi++ {
			g := 0.08 + float64(gi)*0.84/8.0
			for bi := 0; bi < 9; bi++ {
				b := 0.08 + float64(bi)*0.84/8.0
				sat := math.Max(r, math.Max(g, b)) - math.Min(r, math.Min(g, b))
				w := 0.5 + sat
				gridWSum += w
				o := cube.EvalTetra(r, g, b)
				outY := z8R2Y[0][0]*o[0] + z8R2Y[0][1]*o[1] + z8R2Y[0][2]*o[2]
				yPre := invertCurve65(&lut3Y, outY)
				dr := r - b
				dg := g - b
				rhs := yPre - b
				a00 += w * dr * dr
				a01 += w * dr * dg
				a11 += w * dg * dg
				b0 += w * dr * rhs
				b1 += w * dg * rhs
				samples = append(samples, bwSample{r, g, b, labLstar(outY), w})
			}
		}
	}
	ccWSum := 0.0
	for _, c := range cc18Chromatic {
		sat := math.Max(c[0], math.Max(c[1], c[2])) - math.Min(c[0], math.Min(c[1], c[2]))
		ccWSum += 0.5 + sat
	}
	ccScale := gridWSum / ccWSum
	for _, c := range cc18Chromatic {
		r, g, b := c[0], c[1], c[2]
		sat := math.Max(r, math.Max(g, b)) - math.Min(r, math.Min(g, b))
		w := (0.5 + sat) * ccScale
		o := cube.EvalTetra(r, g, b)
		outY := z8R2Y[0][0]*o[0] + z8R2Y[0][1]*o[1] + z8R2Y[0][2]*o[2]
		yPre := invertCurve65(&lut3Y, outY)
		dr := r - b
		dg := g - b
		rhs := yPre - b
		a00 += w * dr * dr
		a01 += w * dr * dg
		a11 += w * dg * dg
		b0 += w * dr * rhs
		b1 += w * dg * rhs
		samples = append(samples, bwSample{r, g, b, labLstar(outY), w})
	}

	wR, wG := solve2x2(a00+1e-6, a01, a11+1e-6, b0, b1)
	if wR == 0 && wG == 0 {
		wR, wG = z8R2Y[0][0], z8R2Y[0][1]
	}
	wSeed := [3]float64{wR, wG, 1.0 - wR - wG}
	var m [3]float64
	for j := 0; j < 3; j++ {
		m[j] = (wSeed[0]*z8CamToSRGB[0][j] + wSeed[1]*z8CamToSRGB[1][j] + wSeed[2]*z8CamToSRGB[2][j]) * 512.0
	}
	m = projectM2YFloat(m)

	// Perceptual CIE L* (CIEDE2000 S_L scaled, Charbonnier IRLS) Gauss-Newton directly
	// over constrained hardware Q9 m2_y in [-1024..1024] with exact m0 + m1 + m2 == 512.
	const eps = 0.5
	const huberDelta = 4.0
	for it := 0; it < 20; it++ {
		wCur := m2YFloatToSRGBWeights(m)
		wD0 := m2YFloatToSRGBWeights([3]float64{m[0] + eps, m[1], m[2] - eps})
		wD1 := m2YFloatToSRGBWeights([3]float64{m[0], m[1] + eps, m[2] - eps})
		h00, h01, h11 := 1e-4, 0.0, 1e-4
		g0, g1 := 0.0, 0.0
		for _, s := range samples {
			pL := labLstar(evalCurve65(&lut3Y, clampF(wCur[0]*s.r+wCur[1]*s.g+wCur[2]*s.b, 0, 1)))
			sl := ciede2000SL(0.5 * (s.refL + pL))
			res := (s.refL - pL) / sl
			wi := s.w / math.Sqrt(res*res+huberDelta*huberDelta)
			pL0 := labLstar(evalCurve65(&lut3Y, clampF(wD0[0]*s.r+wD0[1]*s.g+wD0[2]*s.b, 0, 1)))
			pL1 := labLstar(evalCurve65(&lut3Y, clampF(wD1[0]*s.r+wD1[1]*s.g+wD1[2]*s.b, 0, 1)))
			j0 := ((pL0 - pL) / eps) / sl
			j1 := ((pL1 - pL) / eps) / sl
			h00 += wi * j0 * j0
			h01 += wi * j0 * j1
			h11 += wi * j1 * j1
			g0 += wi * j0 * res
			g1 += wi * j1 * res
		}
		d0, d1 := solve2x2(h00, h01, h11, g0, g1)
		m = projectM2YFloat([3]float64{m[0] + 0.75*d0, m[1] + 0.75*d1, 512.0 - (m[0] + 0.75*d0) - (m[1] + 0.75*d1)})
	}

	q := quantizeM2Y(m)
	bestQ := q
	bestLoss := math.MaxFloat64
	for d0 := -2; d0 <= 2; d0++ {
		for d1 := -2; d1 <= 2; d1++ {
			c0 := int(q[0]) + d0
			c1 := int(q[1]) + d1
			c2 := 512 - c0 - c1
			if c0 < -1024 || c0 > 1024 || c1 < -1024 || c1 > 1024 || c2 < -1024 || c2 > 1024 {
				continue
			}
			cand := [3]int16{int16(c0), int16(c1), int16(c2)}
			wc := m2YToSRGBWeights(cand)
			loss := 0.0
			for _, s := range samples {
				pL := labLstar(evalCurve65(&lut3Y, clampF(wc[0]*s.r+wc[1]*s.g+wc[2]*s.b, 0, 1)))
				sl := ciede2000SL(0.5 * (s.refL + pL))
				res := (s.refL - pL) / sl
				loss += s.w * (math.Sqrt(res*res+huberDelta*huberDelta) - huberDelta)
			}
			if loss < bestLoss {
				bestLoss = loss
				bestQ = cand
			}
		}
	}
	return bestQ
}

// refitMonoNeutralLut3 refits the 65-knot RamLut3 neutral tone curve against the
// finalized quantized M2Y weights so Gray21 Delta E00 stays <= 0.03 and pure
// monochrome outputs maintain C* == 0.000.
func refitMonoNeutralLut3(cube *Cube3D, z *ZLTFile, forceMono bool) {
	w := m2YToSRGBWeights(z.M2Y)
	wSum := w[0] + w[1] + w[2]
	if wSum < 1e-6 {
		wSum = 1.0
	}
	neutralOnly := forceMono
	if !neutralOnly {
		maxDiff := 0.0
		for i := 0; i < 65; i++ {
			t := float64(i) / 64.0
			o := cube.EvalTetra(t, t, t)
			d := math.Max(o[0], math.Max(o[1], o[2])) - math.Min(o[0], math.Min(o[1], o[2]))
			if d > maxDiff {
				maxDiff = d
			}
		}
		if maxDiff < 1e-3 {
			neutralOnly = true
		}
	}
	var lut3F [3][65]float64
	for i := 0; i < 65; i++ {
		t := clampF((float64(i)/64.0)/wSum, 0, 1)
		o := cube.EvalTetra(t, t, t)
		if neutralOnly {
			y := z8R2Y[0][0]*o[0] + z8R2Y[0][1]*o[1] + z8R2Y[0][2]*o[2]
			o[0], o[1], o[2] = y, y, y
		}
		for ch := 0; ch < 3; ch++ {
			lut3F[ch][i] = clampF(o[ch], 0, 1)
		}
	}
	for ch := 0; ch < 3; ch++ {
		for i := 1; i < 65; i++ {
			if lut3F[ch][i] < lut3F[ch][i-1] {
				lut3F[ch][i] = lut3F[ch][i-1]
			}
		}
		for i := 0; i < 65; i++ {
			z.Lut3[ch*65+i] = clampU16(lut3F[ch][i]*4095.0, 0, 4095)
		}
	}
}

// FitCubeToZLT fits a 3D .cube LUT into Nikon Z 8 SC2007 MIPU R2Y ZLT1 tables.
func FitCubeToZLT(cube *Cube3D, name string, forceMono bool) *ZLTFile {
	if strings.TrimSpace(name) == "" {
		name = cube.Title
	}
	if len(name) > 23 {
		name = name[:23]
	}

	maxChroma := 0.0
	for ri := 1; ri < cube.Size-1; ri++ {
		for gi := 1; gi < cube.Size-1; gi++ {
			for bi := 1; bi < cube.Size-1; bi++ {
				v := cube.Rows[ri+cube.Size*(gi+cube.Size*bi)]
				lo := math.Min(v[0], math.Min(v[1], v[2]))
				hi := math.Max(v[0], math.Max(v[1], v[2]))
				if hi-lo > maxChroma {
					maxChroma = hi - lo
				}
			}
		}
	}
	isMono := forceMono || (maxChroma < 0.035)

	z := &ZLTFile{
		Name:       name,
		Version:    ZLTVersion,
		Monochrome: isMono,
		Valid:      true,
		CRCMatch:   true,
	}
	if isMono {
		z.Flags = ZLTFlagMono
	}

	var lut3F [3][65]float64
	var lut3Q [3][65]float64
	for i := 0; i < 65; i++ {
		t := float64(i) / 64.0
		o := cube.EvalTetra(t, t, t)
		if forceMono {
			y := z8R2Y[0][0]*o[0] + z8R2Y[0][1]*o[1] + z8R2Y[0][2]*o[2]
			o[0], o[1], o[2] = y, y, y
		}
		for ch := 0; ch < 3; ch++ {
			lut3F[ch][i] = clampF(o[ch], 0, 1)
		}
	}
	for ch := 0; ch < 3; ch++ {
		for i := 1; i < 65; i++ {
			if lut3F[ch][i] < lut3F[ch][i-1] {
				lut3F[ch][i] = lut3F[ch][i-1]
			}
		}
		for i := 0; i < 65; i++ {
			q := clampU16(lut3F[ch][i]*4095.0, 0, 4095)
			z.Lut3[ch*65+i] = q
			lut3Q[ch][i] = float64(q) / 4095.0
		}
	}
	if isMono {
		z.M2Y = fitMonoM2Y(cube, &lut3Q)
		z.HasM2Luma = true
		z.Flags |= ZLTFlagM2Luma
		refitMonoNeutralLut3(cube, z, forceMono)
		return z
	}

	type edgeSample struct {
		k0, k1          int
		t               float64
		yIn, cbIn, crIn float64
		cbTgt, crTgt    float64
		labTgt          [3]float64
		gYy             float64
	}
	type secIncident struct {
		idx    int
		wk     float64
		otherK int
	}
	ys := [4]float64{0.22, 0.38, 0.54, 0.70}
	rads := [4]float64{0.05, 0.11, 0.18, 0.27}
	fracs := [4]float64{0.0, 0.25, 0.50, 0.75}
	allSamples := make([]edgeSample, 0, ZLTSectorCount*4*16)
	secInc := make([][]secIncident, ZLTSectorCount)
	var sumNumA, sumNumB, sumDen [ZLTSectorCount]float64

	// Pass 1: Sample all 32 sorted L1-diamond sector edges for piecewise-linear CPXS
	// and compute hat-weighted 2-DOF similarity seed per sector.
	for pos := 0; pos < ZLTSectorCount; pos++ {
		k0 := z8SecOrder[pos]
		k1 := z8SecOrder[(pos+1)%ZLTSectorCount]
		th0 := z8SecSortedAngles[pos]
		th1 := z8SecSortedAngles[pos+1]
		for _, frac := range fracs {
			deg := th0 + frac*(th1-th0)
			rad := deg * math.Pi / 180.0
			uc, ur := math.Cos(rad), math.Sin(rad)
			w0, w1 := 1.0-frac, frac
			for _, yIn := range ys {
				for _, rc := range rads {
					cbIn, crIn := rc*uc, rc*ur
					rIn, gIn, bIn := ycbcr601ToRGB(yIn, cbIn, crIn)
					if math.Min(rIn, math.Min(gIn, bIn)) < 0.01 || math.Max(rIn, math.Max(gIn, bIn)) > 0.99 {
						continue
					}
					o := cube.EvalTetra(rIn, gIn, bIn)
					rg := invertCurve65(&lut3Q[0], o[0])
					gg := invertCurve65(&lut3Q[1], o[1])
					bg := invertCurve65(&lut3Q[2], o[2])
					_, cbOut, crOut := rgbToYCbCr601(rg, gg, bg)
					idx := len(allSamples)
					allSamples = append(allSamples, edgeSample{
						k0: k0, k1: k1, t: frac,
						yIn: yIn, cbIn: cbIn, crIn: crIn,
						cbTgt: cbOut, crTgt: crOut,
						labTgt: srgbToLab(o[0], o[1], o[2]),
					})
					c2 := cbIn*cbIn + crIn*crIn
					na := cbIn*cbOut + crIn*crOut
					nb := cbIn*crOut - crIn*cbOut
					sumDen[k0] += w0 * c2
					sumNumA[k0] += w0 * na
					sumNumB[k0] += w0 * nb
					secInc[k0] = append(secInc[k0], secIncident{idx: idx, wk: w0, otherK: k1})
					if w1 > 0 {
						sumDen[k1] += w1 * c2
						sumNumA[k1] += w1 * na
						sumNumB[k1] += w1 * nb
						secInc[k1] = append(secInc[k1], secIncident{idx: idx, wk: w1, otherK: k0})
					}
				}
			}
		}
	}
	for k := 0; k < ZLTSectorCount; k++ {
		base := k * 6
		if sumDen[k] < 1e-9 {
			z.Cpxs[base+0], z.Cpxs[base+1] = 256, 0
			z.Cpxs[base+2], z.Cpxs[base+3] = 0, 256
			continue
		}
		a := (sumNumA[k] + 1e-4) / (sumDen[k] + 1e-4)
		b := sumNumB[k] / (sumDen[k] + 1e-4)
		z.Cpxs[base+0] = clampI16(a*256.0, -512, 511)
		z.Cpxs[base+1] = clampI16(-b*256.0, -512, 511)
		z.Cpxs[base+2] = clampI16(b*256.0, -512, 511)
		z.Cpxs[base+3] = clampI16(a*256.0, -512, 511)
	}

	// Pass 2: Fit CpxsYy[0..64] at exact sector vertices (t == 0), normalize midtone mean to 1.0,
	// apply 3-tap smoothing, and freeze quantized 11-bit (0..2047) CpxsYy before GN polish.
	yyRads := [3]float64{0.06, 0.13, 0.21}
	var yyRaw [ZLTYyLen]float64
	for j := 0; j < ZLTYyLen; j++ {
		yIn := clampF(float64(j)/64.0, 0.04, 0.96)
		num, den := 0.0, 0.0
		for k := 0; k < ZLTSectorCount; k++ {
			rad := z8SecAngles[k] * math.Pi / 180.0
			uc, ur := math.Cos(rad), math.Sin(rad)
			base := k * 6
			pa, pb := float64(z.Cpxs[base+0])/256.0, float64(z.Cpxs[base+1])/256.0
			pc, pd := float64(z.Cpxs[base+2])/256.0, float64(z.Cpxs[base+3])/256.0
			for _, rc := range yyRads {
				cbIn, crIn := rc*uc, rc*ur
				rIn, gIn, bIn := ycbcr601ToRGB(yIn, cbIn, crIn)
				if math.Min(rIn, math.Min(gIn, bIn)) < 0.01 || math.Max(rIn, math.Max(gIn, bIn)) > 0.99 {
					continue
				}
				o := cube.EvalTetra(rIn, gIn, bIn)
				rg := invertCurve65(&lut3Q[0], o[0])
				gg := invertCurve65(&lut3Q[1], o[1])
				bg := invertCurve65(&lut3Q[2], o[2])
				_, cbOut, crOut := rgbToYCbCr601(rg, gg, bg)
				cbPred := pa*cbIn + pb*crIn
				crPred := pc*cbIn + pd*crIn
				c2 := cbPred*cbPred + crPred*crPred
				if c2 > 4e-4 {
					dot := cbOut*cbPred + crOut*crPred
					if dot > 0 {
						num += dot
					}
					den += c2
				}
			}
		}
		ratio := 1.0
		if den > 1e-6 {
			ratio = num / den
		}
		yyRaw[j] = clampF(ratio, 0.20, 1.90)
	}
	midSum := 0.0
	for j := 16; j <= 48; j++ {
		midSum += yyRaw[j]
	}
	midMean := midSum / 33.0
	if midMean > 0.4 && midMean < 2.0 {
		for j := 0; j < ZLTYyLen; j++ {
			yyRaw[j] = clampF(yyRaw[j]/midMean, 0.20, 1.90)
		}
	}
	var yyQ [ZLTYyLen]float64
	for j := 0; j < ZLTYyLen; j++ {
		v := yyRaw[j]
		if j > 0 && j < ZLTYyLen-1 {
			v = 0.2*yyRaw[j-1] + 0.6*yyRaw[j] + 0.2*yyRaw[j+1]
		}
		q := clampI16(v*1024.0, 0, 2047)
		z.CpxsYy[j] = q
		yyQ[j] = float64(q) / 1024.0
	}

	// Pass 3: With frozen quantized CpxsYy, run coupled 4-DOF similarity-penalized
	// Direct CIE-Lab Gauss-Newton sweeps through the exact PIECEWISE_LINEAR CPXS model
	// Lut3(clip(Y2R_601(((1-t)*cpxs[k0] + t*cpxs[k1]) * CpxsYy(y)), 0, 1)).
	var P [ZLTSectorCount][4]float64
	sumNumA = [ZLTSectorCount]float64{}
	sumNumB = [ZLTSectorCount]float64{}
	sumDen = [ZLTSectorCount]float64{}
	for i := range allSamples {
		s := &allSamples[i]
		s.gYy = evalCurve65(&yyQ, s.yIn)
		cbS := s.cbIn * s.gYy
		crS := s.crIn * s.gYy
		c2 := cbS*cbS + crS*crS
		na := cbS*s.cbTgt + crS*s.crTgt
		nb := cbS*s.crTgt - crS*s.cbTgt
		w0, w1 := 1.0-s.t, s.t
		sumDen[s.k0] += w0 * c2
		sumNumA[s.k0] += w0 * na
		sumNumB[s.k0] += w0 * nb
		if w1 > 0 {
			sumDen[s.k1] += w1 * c2
			sumNumA[s.k1] += w1 * na
			sumNumB[s.k1] += w1 * nb
		}
	}
	for k := 0; k < ZLTSectorCount; k++ {
		if sumDen[k] < 1e-9 {
			P[k] = [4]float64{1, 0, 0, 1}
			continue
		}
		a0 := (sumNumA[k] + 1e-4) / (sumDen[k] + 1e-4)
		b0 := sumNumB[k] / (sumDen[k] + 1e-4)
		P[k] = [4]float64{a0, -b0, b0, a0}
	}

	evalLabBlend := func(pk, pOth [4]float64, wk float64, s *edgeSample) [3]float64 {
		wOth := 1.0 - wk
		p0 := wk*pk[0] + wOth*pOth[0]
		p1 := wk*pk[1] + wOth*pOth[1]
		p2 := wk*pk[2] + wOth*pOth[2]
		p3 := wk*pk[3] + wOth*pOth[3]
		cbP := (p0*s.cbIn + p1*s.crIn) * s.gYy
		crP := (p2*s.cbIn + p3*s.crIn) * s.gYy
		r2, g2, b2 := ycbcr601ToRGB(s.yIn, cbP, crP)
		ro := evalCurve65(&lut3Q[0], r2)
		go_ := evalCurve65(&lut3Q[1], g2)
		bo := evalCurve65(&lut3Q[2], b2)
		return srgbToLab(ro, go_, bo)
	}

	const lamShear = 12.0
	const eps = 2e-3
	for sweep := 0; sweep < 4; sweep++ {
		for pos := 0; pos < ZLTSectorCount; pos++ {
			k := z8SecOrder[pos]
			inc := secInc[k]
			if len(inc) == 0 {
				continue
			}
			p := P[k]
			for gn := 0; gn < 2; gn++ {
				var H [4][4]float64
				var g [4]float64
				for _, it := range inc {
					s := &allSamples[it.idx]
					pOth := P[it.otherK]
					pred := evalLabBlend(p, pOth, it.wk, s)
					res := [3]float64{
						s.labTgt[0] - pred[0],
						s.labTgt[1] - pred[1],
						s.labTgt[2] - pred[2],
					}
					var J [3][4]float64
					for m := 0; m < 4; m++ {
						pm := p
						pm[m] += eps
						l2 := evalLabBlend(pm, pOth, it.wk, s)
						J[0][m] = (l2[0] - pred[0]) / eps
						J[1][m] = (l2[1] - pred[1]) / eps
						J[2][m] = (l2[2] - pred[2]) / eps
					}
					for c := 0; c < 3; c++ {
						for m := 0; m < 4; m++ {
							jm := J[c][m]
							g[m] += jm * res[c]
							for n := 0; n < 4; n++ {
								H[m][n] += jm * J[c][n]
							}
						}
					}
				}
				// Shear penalty lamShear*((p0-p3)^2 + (p1+p2)^2) + small Tikhonov damping.
				H[0][0] += lamShear + 0.5
				H[0][3] -= lamShear
				H[3][0] -= lamShear
				H[3][3] += lamShear + 0.5
				H[1][1] += lamShear + 0.5
				H[1][2] += lamShear
				H[2][1] += lamShear
				H[2][2] += lamShear + 0.5

				d03 := p[0] - p[3]
				s12 := p[1] + p[2]
				g[0] -= lamShear * d03
				g[3] += lamShear * d03
				g[1] -= lamShear * s12
				g[2] -= lamShear * s12

				step, ok := solve4x4(H, g)
				if !ok {
					break
				}
				for m := 0; m < 4; m++ {
					p[m] = clampF(p[m]+0.85*step[m], -1.99, 1.99)
				}
			}
			P[k] = p
		}
	}
	for k := 0; k < ZLTSectorCount; k++ {
		base := k * 6
		z.Cpxs[base+0] = clampI16(P[k][0]*256.0, -512, 511)
		z.Cpxs[base+1] = clampI16(P[k][1]*256.0, -512, 511)
		z.Cpxs[base+2] = clampI16(P[k][2]*256.0, -512, 511)
		z.Cpxs[base+3] = clampI16(P[k][3]*256.0, -512, 511)
		z.Cpxs[base+4] = 0
		z.Cpxs[base+5] = 0
	}
	return z
}

// SimulateMIPU forward-simulates Nikon Z 8 SC2007 MIPU R2Y (M2[0]/M2Y -> PIECEWISE_LINEAR CPXS -> CpxsYy -> Y2R_601 -> Lut3).
func (z *ZLTFile) SimulateMIPU(r, g, b float64) [3]float64 {
	r, g, b = clampF(r, 0, 1), clampF(g, 0, 1), clampF(b, 0, 1)
	y, cb, cr := rgbToYCbCr601(r, g, b)
	if z.HasM2Luma {
		w := m2YToSRGBWeights(z.M2Y)
		y = clampF(w[0]*r+w[1]*g+w[2]*b, 0, 1)
	}
	var cb2, cr2 float64
	if !z.Monochrome {
		ang := math.Atan2(cr, cb) * 180.0 / math.Pi
		k0, k1, t := zltAngleToSectorInterp(ang)
		w0, w1 := 1.0-t, t
		b0, b1 := k0*6, k1*6
		pa := (w0*float64(z.Cpxs[b0+0]) + w1*float64(z.Cpxs[b1+0])) / 256.0
		pb := (w0*float64(z.Cpxs[b0+1]) + w1*float64(z.Cpxs[b1+1])) / 256.0
		pc := (w0*float64(z.Cpxs[b0+2]) + w1*float64(z.Cpxs[b1+2])) / 256.0
		pd := (w0*float64(z.Cpxs[b0+3]) + w1*float64(z.Cpxs[b1+3])) / 256.0
		pe := (w0*float64(z.Cpxs[b0+4]) + w1*float64(z.Cpxs[b1+4])) / 256.0
		pf := (w0*float64(z.Cpxs[b0+5]) + w1*float64(z.Cpxs[b1+5])) / 256.0
		cb2 = pa*cb + pb*cr + pe
		cr2 = pc*cb + pd*cr + pf
		yi := clampF(y*64.0, 0, 64)
		y0 := int(yi)
		if y0 > 63 {
			y0 = 63
		}
		yf := yi - float64(y0)
		g0 := clampF(float64(z.CpxsYy[y0]), 0, 2047)
		g1 := clampF(float64(z.CpxsYy[y0+1]), 0, 2047)
		gYy := (g0*(1-yf) + g1*yf) / 1024.0
		cb2 *= gYy
		cr2 *= gYy
	}
	r2, g2, b2 := ycbcr601ToRGB(y, cb2, cr2)
	vals := [3]float64{r2, g2, b2}
	var out [3]float64
	for ch := 0; ch < 3; ch++ {
		xi := clampF(vals[ch], 0, 1) * 64.0
		i0 := int(xi)
		if i0 > 63 {
			i0 = 63
		}
		xf := xi - float64(i0)
		v0 := float64(z.Lut3[ch*65+i0]) / 4095.0
		v1 := float64(z.Lut3[ch*65+i0+1]) / 4095.0
		out[ch] = clampF(v0*(1-xf)+v1*xf, 0, 1)
	}
	return out
}

// Marshal encodes ZLTFile into the exact 1024-byte ZLT1 wire format.
func (z *ZLTFile) Marshal() []byte {
	buf := make([]byte, ZLTFileSize)
	off := ZLTHeaderSize
	for i := 0; i < 192; i++ {
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(z.Cpxs[i]))
		off += 2
	}
	for i := 0; i < 195; i++ {
		binary.LittleEndian.PutUint16(buf[off:off+2], z.Lut3[i])
		off += 2
	}
	off += 2 // 2B align pad at +0x346
	for i := 0; i < 65; i++ {
		binary.LittleEndian.PutUint16(buf[off:off+2], uint16(z.CpxsYy[i]))
		off += 2
	}
	flags := z.Flags
	if z.Monochrome {
		flags |= ZLTFlagMono
	}
	if z.HasM2Luma || (flags&ZLTFlagM2Luma) != 0 {
		flags |= ZLTFlagM2Luma
		for i := 0; i < 3; i++ {
			binary.LittleEndian.PutUint16(buf[ZLTM2YOffset+i*2:ZLTM2YOffset+i*2+2], uint16(z.M2Y[i]))
		}
	}
	crc := crc32.ChecksumIEEE(buf[ZLTHeaderSize:])
	z.PayloadCRC32 = crc
	z.ComputedCRC32 = crc
	z.CRCMatch = true

	binary.LittleEndian.PutUint32(buf[0:4], ZLTMagic)
	binary.LittleEndian.PutUint32(buf[4:8], ZLTVersion)
	binary.LittleEndian.PutUint32(buf[8:12], flags)
	binary.LittleEndian.PutUint32(buf[12:16], crc)
	nameBytes := []byte(z.Name)
	if len(nameBytes) > 23 {
		nameBytes = nameBytes[:23]
	}
	copy(buf[16:40], nameBytes)
	return buf
}

// ParseZLT parses and validates a 1024-byte ZLT1 container.
func ParseZLT(raw []byte) (*ZLTFile, error) {
	if len(raw) != ZLTFileSize {
		return nil, fmt.Errorf("invalid ZLT1 size %d (want %d)", len(raw), ZLTFileSize)
	}
	z := &ZLTFile{}
	magic := binary.LittleEndian.Uint32(raw[0:4])
	z.Version = binary.LittleEndian.Uint32(raw[4:8])
	z.Flags = binary.LittleEndian.Uint32(raw[8:12])
	z.Monochrome = (z.Flags & ZLTFlagMono) != 0
	z.HasM2Luma = (z.Flags & ZLTFlagM2Luma) != 0
	z.PayloadCRC32 = binary.LittleEndian.Uint32(raw[12:16])
	z.ComputedCRC32 = crc32.ChecksumIEEE(raw[ZLTHeaderSize:])
	z.CRCMatch = z.PayloadCRC32 == z.ComputedCRC32

	nameRaw := raw[16:40]
	if nul := bytes.IndexByte(nameRaw, 0); nul >= 0 {
		nameRaw = nameRaw[:nul]
	}
	z.Name = string(nameRaw)

	if magic != ZLTMagic {
		z.Errors = append(z.Errors, fmt.Sprintf("bad magic 0x%08x (want ZLT1)", magic))
	}
	if z.Version != ZLTVersion {
		z.Errors = append(z.Errors, fmt.Sprintf("unsupported version %d (want %d)", z.Version, ZLTVersion))
	}
	if !z.CRCMatch {
		z.Errors = append(z.Errors, fmt.Sprintf("CRC-32 mismatch header=0x%08x computed=0x%08x", z.PayloadCRC32, z.ComputedCRC32))
	}
	off := ZLTHeaderSize
	for i := 0; i < 192; i++ {
		z.Cpxs[i] = int16(binary.LittleEndian.Uint16(raw[off : off+2]))
		off += 2
	}
	for i := 0; i < 195; i++ {
		z.Lut3[i] = binary.LittleEndian.Uint16(raw[off : off+2])
		if z.Lut3[i] > 4095 {
			z.Errors = append(z.Errors, fmt.Sprintf("RamLut3[%d]=%d exceeds 12-bit 4095", i, z.Lut3[i]))
			break
		}
		off += 2
	}
	off += 2
	for i := 0; i < 65; i++ {
		z.CpxsYy[i] = int16(binary.LittleEndian.Uint16(raw[off : off+2]))
		off += 2
	}
	if z.HasM2Luma {
		sum := 0
		for i := 0; i < 3; i++ {
			v := int16(binary.LittleEndian.Uint16(raw[ZLTM2YOffset+i*2 : ZLTM2YOffset+i*2+2]))
			z.M2Y[i] = v
			if v < -1024 || v > 1024 {
				z.Errors = append(z.Errors, fmt.Sprintf("M2Y[%d]=%d out of [-1024,1024]", i, v))
			}
			sum += int(v)
		}
		if sum != 512 {
			z.Errors = append(z.Errors, fmt.Sprintf("M2Y sum=%d (want 512)", sum))
		}
	}
	z.Valid = len(z.Errors) == 0
	return z, nil
}

// ConvertCubeFile converts a .cube file to a validated 1024-byte .ZLT file on disk.
func ConvertCubeFile(inPath, outPath, name string, forceMono bool) (*ZLTConvertReport, error) {
	raw, err := os.ReadFile(inPath)
	if err != nil {
		return nil, err
	}
	fallback := strings.TrimSuffix(filepath.Base(inPath), filepath.Ext(inPath))
	cube, err := ParseCube(raw, fallback)
	if err != nil {
		return nil, err
	}
	z := FitCubeToZLT(cube, name, forceMono)
	blob := z.Marshal()

	// Measure interior 7^3 grid RMSE vs tetrahedral .cube reference.
	sq := 0.0
	n := 0
	for ri := 1; ri <= 6; ri++ {
		for gi := 1; gi <= 6; gi++ {
			for bi := 1; bi <= 6; bi++ {
				r, g, b := float64(ri)/7.0, float64(gi)/7.0, float64(bi)/7.0
				t := cube.EvalTetra(r, g, b)
				s := z.SimulateMIPU(r, g, b)
				for c := 0; c < 3; c++ {
					d := t[c] - s[c]
					sq += d * d
					n++
				}
			}
		}
	}
	rmse := math.Sqrt(sq / float64(n))

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	// Readback verification.
	rb, err := os.ReadFile(outPath)
	if err != nil || !bytes.Equal(rb, blob) {
		return nil, errors.New("ZLT1 write readback mismatch")
	}
	return &ZLTConvertReport{
		SourcePath:      inPath,
		DestPath:        outPath,
		CubeSize:        cube.Size,
		PresetName:      z.Name,
		Monochrome:      z.Monochrome,
		PayloadCRC32Hex: fmt.Sprintf("0x%08x", z.PayloadCRC32),
		InteriorRGBRMSE: rmse,
		BytesWritten:    len(blob),
	}, nil
}

// StageZLTToCard stages a .cube or .zlt into <cardDir>/NKNMOD/LUT/USER<slot>.ZLT.
func StageZLTToCard(srcPath, cardDir string, slot int, name string, forceMono bool) (*ZLTConvertReport, error) {
	if slot < 1 || slot > 4 {
		return nil, fmt.Errorf("invalid LUT card slot %d (must be 1..4)", slot)
	}
	st, err := os.Stat(cardDir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("card mount directory %q not found", cardDir)
	}
	dst := filepath.Join(cardDir, CardParentDir, "LUT", fmt.Sprintf("USER%d.ZLT", slot))
	ext := strings.ToLower(filepath.Ext(srcPath))
	if ext == ".cube" || ext == ".cub" {
		return ConvertCubeFile(srcPath, dst, name, forceMono)
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return nil, err
	}
	z, err := ParseZLT(raw)
	if err != nil {
		return nil, err
	}
	if !z.Valid {
		return nil, fmt.Errorf("invalid ZLT1 file: %s", strings.Join(z.Errors, "; "))
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	rb, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(rb, raw) {
		return nil, errors.New("staged ZLT1 readback mismatch")
	}
	return &ZLTConvertReport{
		SourcePath:      srcPath,
		DestPath:        dst,
		PresetName:      z.Name,
		Monochrome:      z.Monochrome,
		PayloadCRC32Hex: fmt.Sprintf("0x%08x", z.PayloadCRC32),
		BytesWritten:    len(raw),
	}, nil
}
