// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
package z8

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func makeSyntheticCube(size int, fn func(r, g, b float64) (float64, float64, float64)) []byte {
	var sb strings.Builder
	sb.WriteString("TITLE \"Synthetic Test\"\n")
	sb.WriteString(fmt.Sprintf("LUT_3D_SIZE %d\n", size))
	sb.WriteString("DOMAIN_MIN 0.0 0.0 0.0\nDOMAIN_MAX 1.0 1.0 1.0\n")
	for bi := 0; bi < size; bi++ {
		b := float64(bi) / float64(size-1)
		for gi := 0; gi < size; gi++ {
			g := float64(gi) / float64(size-1)
			for ri := 0; ri < size; ri++ {
				r := float64(ri) / float64(size-1)
				ro, go_, bo := fn(r, g, b)
				sb.WriteString(fmt.Sprintf("%.6f %.6f %.6f\n", ro, go_, bo))
			}
		}
	}
	return []byte(sb.String())
}

func TestCubeToZLTAndStageRoundTrip(t *testing.T) {
	// 1. Identity 9^3 cube -> near-identity Cpxs (~256 diag, ~0 off-diag) & linear RamLut3.
	idRaw := makeSyntheticCube(9, func(r, g, b float64) (float64, float64, float64) { return r, g, b })
	idCube, err := ParseCube(idRaw, "Identity")
	if err != nil {
		t.Fatalf("ParseCube identity: %v", err)
	}
	zId := FitCubeToZLT(idCube, "Identity", false)
	if zId.Monochrome {
		t.Fatalf("identity cube wrongly detected as monochrome")
	}
	for k := 0; k < 32; k++ {
		pa, pb, pc, pd := zId.Cpxs[k*6], zId.Cpxs[k*6+1], zId.Cpxs[k*6+2], zId.Cpxs[k*6+3]
		if math.Abs(float64(pa-256)) > 6 || math.Abs(float64(pd-256)) > 6 || math.Abs(float64(pb)) > 6 || math.Abs(float64(pc)) > 6 {
			t.Fatalf("sector %d identity drift: (%d,%d,%d,%d)", k, pa, pb, pc, pd)
		}
	}
	blob := zId.Marshal()
	if len(blob) != ZLTFileSize {
		t.Fatalf("Marshal len=%d want %d", len(blob), ZLTFileSize)
	}
	parsed, err := ParseZLT(blob)
	if err != nil || !parsed.Valid || !parsed.CRCMatch || parsed.Name != "Identity" {
		t.Fatalf("ParseZLT round-trip failed: err=%v parsed=%+v", err, parsed)
	}

	// Corrupt 1 payload byte -> CRC mismatch detected.
	bad := append([]byte(nil), blob...)
	bad[100] ^= 0x55
	badParsed, err := ParseZLT(bad)
	if err != nil {
		t.Fatalf("ParseZLT bad unexpected err: %v", err)
	}
	if badParsed.Valid || badParsed.CRCMatch {
		t.Fatalf("expected CRC mismatch on corrupted ZLT1")
	}

	// 2. Red-weighted superpanchromatic Monochrome cube -> auto-detected Monochrome with M2Y!
	monoRaw := makeSyntheticCube(9, func(r, g, b float64) (float64, float64, float64) {
		y := 0.62*r + 0.30*g + 0.08*b
		return y, y, y
	})
	dir := t.TempDir()
	monoCubePath := filepath.Join(dir, "mono_test.cube")
	if err := os.WriteFile(monoCubePath, monoRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	cardDir := filepath.Join(dir, "card")
	if err := os.MkdirAll(cardDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rep, err := StageZLTToCard(monoCubePath, cardDir, 1, "Mono Test", false)
	if err != nil {
		t.Fatalf("StageZLTToCard: %v", err)
	}
	if !rep.Monochrome || rep.BytesWritten != ZLTFileSize {
		t.Fatalf("unexpected mono stage report: %+v", rep)
	}
	if rep.InteriorRGBRMSE > 0.015 {
		t.Fatalf("superpan mono RMSE too high: %.4f (M2Y not compensating spectral mix)", rep.InteriorRGBRMSE)
	}
	stagedPath := filepath.Join(cardDir, CardParentDir, "LUT", "USER1.ZLT")
	stagedRaw, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatalf("expected staged USER1.ZLT: %v", err)
	}
	monoParsed, err := ParseZLT(stagedRaw)
	if err != nil || !monoParsed.Valid || !monoParsed.HasM2Luma {
		t.Fatalf("expected valid M2Luma ZLT1: err=%v parsed=%+v", err, monoParsed)
	}
	if int(monoParsed.M2Y[0])+int(monoParsed.M2Y[1])+int(monoParsed.M2Y[2]) != 512 {
		t.Fatalf("M2Y sum != 512: %v", monoParsed.M2Y)
	}
	realized := m2YToSRGBWeights(monoParsed.M2Y)
	wantW := [3]float64{0.62, 0.30, 0.08}
	for ch := 0; ch < 3; ch++ {
		if math.Abs(realized[ch]-wantW[ch]) > 0.01 {
			t.Fatalf("superpan realized sRGB weight[%d]=%.4f want %.4f (M2Y=%v)", ch, realized[ch], wantW[ch], monoParsed.M2Y)
		}
	}
}

func TestZ8M20Q9MatrixConsistency(t *testing.T) {
	// All 3 rows of M2[0] are Q9 (/512): neutral white (1,1,1) maps to (1,1,1),
	// inv(Y2R * M2[0]) maps sRGB into positive-weight camera space, and stock
	// M2[0] Y-row [192,316,4] recovers BT.601 luma weights z8R2Y[0].
	for r := 0; r < 3; r++ {
		sumC2S := z8CamToSRGB[r][0] + z8CamToSRGB[r][1] + z8CamToSRGB[r][2]
		sumS2C := z8SRGBToCam[r][0] + z8SRGBToCam[r][1] + z8SRGBToCam[r][2]
		if math.Abs(sumC2S-1.0) > 1e-9 || math.Abs(sumS2C-1.0) > 1e-9 {
			t.Fatalf("row %d neutral sum drift: C2S=%.9f S2C=%.9f", r, sumC2S, sumS2C)
		}
		for c := 0; c < 3; c++ {
			if z8SRGBToCam[r][c] < -1e-3 {
				t.Fatalf("z8SRGBToCam[%d][%d]=%.6f unexpectedly negative (Q10 divisor bug?)", r, c, z8SRGBToCam[r][c])
			}
		}
	}
	prod := mat3Mul(z8CamToSRGB, z8SRGBToCam)
	for r := 0; r < 3; r++ {
		for c := 0; c < 3; c++ {
			want := 0.0
			if r == c {
				want = 1.0
			}
			if math.Abs(prod[r][c]-want) > 1e-9 {
				t.Fatalf("(C2S*S2C)[%d][%d]=%.9f want %.1f", r, c, prod[r][c], want)
			}
		}
	}
	stockW := m2YToSRGBWeights([3]int16{192, 316, 4})
	for c := 0; c < 3; c++ {
		if math.Abs(stockW[c]-z8R2Y[0][c]) > 1e-9 {
			t.Fatalf("stock M2Y realized weight[%d]=%.9f want R2Y[0][%d]=%.9f", c, stockW[c], c, z8R2Y[0][c])
		}
	}
}

func TestCPXSPiecewiseLinearInterpolation(t *testing.T) {
	// Verify SC2007 CPXS hardware PIECEWISE_LINEAR interpolation between two adjacent
	// sorted L1-diamond sectors (including wrap-around across 360 -> 0 deg).
	z := &ZLTFile{
		Name:    "PWL Test",
		Version: ZLTVersion,
		Valid:   true,
	}
	for i := 0; i < 65; i++ {
		z.CpxsYy[i] = 1024 // 1.0x unity
		v := uint16(math.Round(float64(i) * 4095.0 / 64.0))
		z.Lut3[i] = v
		z.Lut3[65+i] = v
		z.Lut3[130+i] = v
	}
	for k := 0; k < ZLTSectorCount; k++ {
		z.Cpxs[k*6+0] = 256
		z.Cpxs[k*6+3] = 256
	}
	// Perturb sector k=0 (180 deg) Pa from 256 -> 384 (+50% Cb gain), leaving adjacent
	// k=1 (188.130 deg) and k=17 (171.870 deg) at 256.
	z.Cpxs[0*6+0] = 384

	// At exact midpoint between k=0 (180 deg) and k=1 (188.1301 deg), t == 0.5 -> Pa_eff == 320.
	thMid := 0.5 * (z8SecAngles[0] + z8SecAngles[1])
	k0, k1, blend := zltAngleToSectorInterp(thMid)
	if k0 != 0 || k1 != 1 || math.Abs(blend-0.5) > 1e-9 {
		t.Fatalf("midpoint interp got (k0=%d, k1=%d, t=%.9f) want (0, 1, 0.5)", k0, k1, blend)
	}
	rad := thMid * math.Pi / 180.0
	cbIn, crIn := 0.18*math.Cos(rad), 0.18*math.Sin(rad)
	rIn, gIn, bIn := ycbcr601ToRGB(0.5, cbIn, crIn)
	out := z.SimulateMIPU(rIn, gIn, bIn)
	_, cbOut, crOut := rgbToYCbCr601(out[0], out[1], out[2])
	wantCb := (320.0 / 256.0) * cbIn
	wantCr := crIn
	if math.Abs(cbOut-wantCb) > 1e-3 || math.Abs(crOut-wantCr) > 1e-3 {
		t.Fatalf("PWL midpoint (cb,cr)=(%.5f,%.5f) want (%.5f,%.5f)", cbOut, crOut, wantCb, wantCr)
	}

	// Verify wrap-around sector edge between pos=31 (k=9, 351.870 deg) and pos=0 (k=8, 0 deg).
	wrapDeg := 355.934948822922
	wk0, wk1, wt := zltAngleToSectorInterp(wrapDeg)
	if wk0 != 9 || wk1 != 8 || math.Abs(wt-0.5) > 1e-5 {
		t.Fatalf("wrap-around interp got (k0=%d, k1=%d, t=%.6f) want (9, 8, 0.5)", wk0, wk1, wt)
	}
}

func TestMonoM2YBoundsSumAndNeutrality(t *testing.T) {
	// Test both an extreme red-pass filter (pushing SC2007 M2Y bounds) and a physically
	// nonlinear linear-light B&W film emulsion (sRGB -> linear -> mix -> sRGB).
	cases := []struct {
		name string
		fn   func(r, g, b float64) (float64, float64, float64)
	}{
		{
			name: "ExtremeRed",
			fn: func(r, g, b float64) (float64, float64, float64) {
				y := clampF(1.35*r-0.25*g-0.10*b, 0, 1)
				return y, y, y
			},
		},
		{
			name: "LinearSuperpan",
			fn: func(r, g, b float64) (float64, float64, float64) {
				yl := 0.56*srgbToLin1(r) + 0.36*srgbToLin1(g) + 0.08*srgbToLin1(b)
				var y float64
				if yl <= 0.0031308 {
					y = 12.92 * yl
				} else {
					y = 1.055*math.Pow(yl, 1.0/2.4) - 0.055
				}
				y = clampF(y, 0, 1)
				return y, y, y
			},
		},
	}
	for _, tc := range cases {
		cube, err := ParseCube(makeSyntheticCube(9, tc.fn), tc.name)
		if err != nil {
			t.Fatalf("%s ParseCube: %v", tc.name, err)
		}
		z := FitCubeToZLT(cube, tc.name, true)
		if !z.Monochrome || !z.HasM2Luma {
			t.Fatalf("%s expected monochrome + HasM2Luma", tc.name)
		}
		sum := int(z.M2Y[0]) + int(z.M2Y[1]) + int(z.M2Y[2])
		if sum != 512 {
			t.Fatalf("%s M2Y=%v sum=%d want 512", tc.name, z.M2Y, sum)
		}
		for i, v := range z.M2Y {
			if v < -1024 || v > 1024 {
				t.Fatalf("%s M2Y[%d]=%d out of [-1024,1024]", tc.name, i, v)
			}
		}
		// Verify ZLT1 binary round-trip validation and pure neutral gray ramp (C* == 0).
		parsed, err := ParseZLT(z.Marshal())
		if err != nil || !parsed.Valid {
			t.Fatalf("%s ParseZLT invalid: err=%v errors=%v", tc.name, err, parsed.Errors)
		}
		for step := 0; step <= 20; step++ {
			g := float64(step) / 20.0
			out := z.SimulateMIPU(g, g, g)
			if out[0] != out[1] || out[1] != out[2] {
				t.Fatalf("%s gray step %d non-neutral RGB=%v", tc.name, step, out)
			}
			ref := cube.EvalTetra(g, g, g)
			if math.Abs(labLstar(out[0])-labLstar(ref[0])) > 0.05 {
				t.Fatalf("%s gray step %d L* drift=%.4f", tc.name, step, math.Abs(labLstar(out[0])-labLstar(ref[0])))
			}
		}
	}
}

func TestSimulateMIPUMatchesPythonEvalZLT1(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	verifyPy := filepath.Join(repoRoot, "scripts", "verify_film_luts.py")
	zltFiles := []string{
		filepath.Join(repoRoot, "dist", "film-luts", "zlt", "VELVIA50.ZLT"),
		filepath.Join(repoRoot, "dist", "film-luts", "zlt", "02REALA.ZLT"),
		filepath.Join(repoRoot, "dist", "film-luts", "zlt", "POLASX70.ZLT"),
		filepath.Join(repoRoot, "dist", "film-luts", "zlt", "ADXHR50.ZLT"),
	}
	if _, err := os.Stat(verifyPy); err != nil {
		t.Skip("verify_film_luts.py not present")
	}
	for _, zp := range zltFiles {
		if _, err := os.Stat(zp); err != nil {
			t.Skipf("compiled ZLT %s not present", zp)
		}
	}

	pyCode := `import json, pathlib, sys, numpy as np
sys.path.insert(0, sys.argv[1])
from scripts.verify_film_luts import load_zlt1, eval_zlt1, build_patch_palette
cc24, gray21, hue36 = build_patch_palette()
pts = np.vstack([cc24, gray21, hue36])
out = {}
for zp in sys.argv[2:]:
    z = load_zlt1(pathlib.Path(zp))
    out[zp] = eval_zlt1(z, pts).tolist()
print(json.dumps({"pts": pts.tolist(), "out": out}))`

	args := append([]string{"-c", pyCode, repoRoot}, zltFiles...)
	rawOut, err := exec.Command("python3", args...).Output()
	if err != nil {
		t.Skipf("python3/numpy parity helper unavailable: %v", err)
	}
	var payload struct {
		Pts [][3]float64            `json:"pts"`
		Out map[string][][3]float64 `json:"out"`
	}
	if err := json.Unmarshal(rawOut, &payload); err != nil {
		t.Fatalf("unmarshal python parity output: %v", err)
	}

	maxDiff := 0.0
	for _, zp := range zltFiles {
		blob, err := os.ReadFile(zp)
		if err != nil {
			t.Fatalf("read %s: %v", zp, err)
		}
		z, err := ParseZLT(blob)
		if err != nil || !z.Valid {
			t.Fatalf("ParseZLT %s invalid: err=%v errors=%v", zp, err, z.Errors)
		}
		pyVals := payload.Out[zp]
		if len(pyVals) != len(payload.Pts) {
			t.Fatalf("%s len mismatch %d vs %d", zp, len(pyVals), len(payload.Pts))
		}
		for i, rgb := range payload.Pts {
			got := z.SimulateMIPU(rgb[0], rgb[1], rgb[2])
			for c := 0; c < 3; c++ {
				d := math.Abs(got[c] - pyVals[i][c])
				if d > maxDiff {
					maxDiff = d
				}
				if d >= 1e-6 {
					t.Fatalf("%s pt[%d] ch[%d]: Go=%.9f Py=%.9f diff=%.3e (>= 1e-6)",
						filepath.Base(zp), i, c, got[c], pyVals[i][c], d)
				}
			}
		}
	}
	t.Logf("Go SimulateMIPU vs Python eval_zlt1 max |diff| across %d ZLTs x %d patches = %.3e (< 1e-6)",
		len(zltFiles), len(payload.Pts), maxDiff)
}
