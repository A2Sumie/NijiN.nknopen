// SPDX-License-Identifier: Apache-2.0
// Clean-room Nikon Z 8 (v3.12 / EXPEED 7 SC2007 + Sony IMX609) Single-Stream DGO
// discovery engine, SPI8 full-page dump/diff utilities, Bayer DGO signature &
// frame-integrity analyzers, and sensor readout timing / idle-tick ("空 ticks")
// audit & speedup probing.
//
// Zero camera firmware bytes are included. All mailbox opcodes and wire layouts
// match firmware/nknmod/nknprobe_abi.h byte-for-byte.
package z8

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// SPI8 Full-Page Dump & Side-by-Side Register Diff Engine
// ============================================================================

// Spi8DumpEntry describes one IMX609 SPI8 register byte from CMD_SPI8_DUMP_RANGE.
type Spi8DumpEntry struct {
	Reg    uint16 `json:"reg"`
	RegHex string `json:"reg_hex"`
	Name   string `json:"name"`
	Val    uint8  `json:"val"`
	ValHex string `json:"val_hex"`
	Detail string `json:"detail,omitempty"`
}

// Spi8RegDiff records one differing IMX609 SPI8 register between two dumps.
type Spi8RegDiff struct {
	Reg         uint16 `json:"reg"`
	RegHex      string `json:"reg_hex"`
	Name        string `json:"name"`
	OldVal      uint8  `json:"old_val"`
	OldHex      string `json:"old_hex"`
	NewVal      uint8  `json:"new_val"`
	NewHex      string `json:"new_hex"`
	ChangedMask uint8  `json:"changed_mask"`
	ChangedBits string `json:"changed_bits"`
	OldDetail   string `json:"old_detail,omitempty"`
	NewDetail   string `json:"new_detail,omitempty"`
}

// Spi8DumpDiff summarizes register differences between a baseline dump and a current dump.
type Spi8DumpDiff struct {
	BaselineStartHex string        `json:"baseline_start_hex"`
	BaselineLength   uint32        `json:"baseline_length"`
	CurrentStartHex  string        `json:"current_start_hex"`
	CurrentLength    uint32        `json:"current_length"`
	ComparedCount    int           `json:"compared_count"`
	ChangedCount     int           `json:"changed_count"`
	UnchangedCount   int           `json:"unchanged_count"`
	Changes          []Spi8RegDiff `json:"changes"`
}

// Spi8DumpReport is the structured output of `z8 cmos spi8-dump`.
type Spi8DumpReport struct {
	CapturedAt  string          `json:"captured_at"`
	StartReg    uint16          `json:"start_reg"`
	StartRegHex string          `json:"start_reg_hex"`
	Length      uint32          `json:"length"`
	RawHex      string          `json:"raw_hex"`
	Entries     []Spi8DumpEntry `json:"entries"`
	Diff        *Spi8DumpDiff   `json:"diff,omitempty"`
}

// BuildSpi8DumpReport decodes raw consecutive IMX609 SPI8 register bytes starting at startReg.
func BuildSpi8DumpReport(startReg uint16, data []byte) *Spi8DumpReport {
	entries := make([]Spi8DumpEntry, len(data))
	for i, v := range data {
		r := uint16(uint32(startReg) + uint32(i))
		name, detail := DescribeIMX609Reg(r, v)
		entries[i] = Spi8DumpEntry{
			Reg:    r,
			RegHex: fmt.Sprintf("0x%04x", r),
			Name:   name,
			Val:    v,
			ValHex: fmt.Sprintf("0x%02x", v),
			Detail: detail,
		}
	}
	return &Spi8DumpReport{
		CapturedAt:  time.Now().UTC().Format(time.RFC3339),
		StartReg:    startReg,
		StartRegHex: fmt.Sprintf("0x%04x", startReg),
		Length:      uint32(len(data)),
		RawHex:      hex.EncodeToString(data),
		Entries:     entries,
	}
}

// FormatChangedBits returns a concise bit-transition listing (e.g. "b0(0->1),b3(1->0)").
func FormatChangedBits(oldV, newV uint8) string {
	diff := oldV ^ newV
	if diff == 0 {
		return ""
	}
	var parts []string
	for bit := 0; bit < 8; bit++ {
		mask := uint8(1 << bit)
		if diff&mask != 0 {
			o := (oldV >> bit) & 1
			n := (newV >> bit) & 1
			parts = append(parts, fmt.Sprintf("b%d(%d->%d)", bit, o, n))
		}
	}
	return strings.Join(parts, ",")
}

// Spi8DumpRegMap extracts an address->value map from a Spi8DumpReport (supports
// both decoded Entries and compact RawHex payloads).
func Spi8DumpRegMap(rep *Spi8DumpReport) map[uint16]uint8 {
	m := make(map[uint16]uint8)
	if rep == nil {
		return m
	}
	if len(rep.Entries) > 0 {
		for _, e := range rep.Entries {
			m[e.Reg] = e.Val
		}
		return m
	}
	if rep.RawHex != "" {
		if raw, err := hex.DecodeString(strings.TrimSpace(rep.RawHex)); err == nil {
			for i, v := range raw {
				m[uint16(uint32(rep.StartReg)+uint32(i))] = v
			}
		}
	}
	return m
}

// DiffSpi8Dumps compares two IMX609 SPI8 dumps over all shared register addresses.
func DiffSpi8Dumps(base, cur *Spi8DumpReport) *Spi8DumpDiff {
	baseMap := Spi8DumpRegMap(base)
	curMap := Spi8DumpRegMap(cur)

	out := &Spi8DumpDiff{
		Changes: []Spi8RegDiff{},
	}
	if base != nil {
		out.BaselineStartHex = base.StartRegHex
		out.BaselineLength = base.Length
	}
	if cur != nil {
		out.CurrentStartHex = cur.StartRegHex
		out.CurrentLength = cur.Length
	}

	var common []uint16
	for r := range curMap {
		if _, ok := baseMap[r]; ok {
			common = append(common, r)
		}
	}
	sort.Slice(common, func(i, j int) bool { return common[i] < common[j] })

	for _, r := range common {
		oldV := baseMap[r]
		newV := curMap[r]
		out.ComparedCount++
		if oldV == newV {
			out.UnchangedCount++
			continue
		}
		out.ChangedCount++
		name, newDetail := DescribeIMX609Reg(r, newV)
		_, oldDetail := DescribeIMX609Reg(r, oldV)
		out.Changes = append(out.Changes, Spi8RegDiff{
			Reg:         r,
			RegHex:      fmt.Sprintf("0x%04x", r),
			Name:        name,
			OldVal:      oldV,
			OldHex:      fmt.Sprintf("0x%02x", oldV),
			NewVal:      newV,
			NewHex:      fmt.Sprintf("0x%02x", newV),
			ChangedMask: oldV ^ newV,
			ChangedBits: FormatChangedBits(oldV, newV),
			OldDetail:   oldDetail,
			NewDetail:   newDetail,
		})
	}
	return out
}

// LoadSpi8DumpFile loads a previously saved `z8 cmos spi8-dump` JSON baseline.
func LoadSpi8DumpFile(path string) (*Spi8DumpReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read spi8 dump %s: %w", path, err)
	}
	var rep Spi8DumpReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("parse spi8 dump JSON %s: %w", path, err)
	}
	if len(rep.Entries) == 0 && rep.RawHex == "" {
		return nil, fmt.Errorf("spi8 dump %s contains no register entries", path)
	}
	return &rep, nil
}

// ============================================================================
// Pure-Go Single-Stream DGO Bayer Analyzer & Classifier + Frame Integrity Check
// ============================================================================

// Single-stream DGO classification verdicts.
const (
	DGOVerdictLinkErr        = "LINK_ERR"
	DGOVerdictInterleavedDGO = "HIT_INTERLEAVED_DGO"
	DGOVerdictFusedDGO       = "HIT_FUSED_DGO"
	DGOVerdictFormatChange   = "HIT_FORMAT_CHANGE"
	DGOVerdictStockHCG       = "STOCK_HCG"
	DGOVerdictStockLCG       = "STOCK_LCG"
	DGOVerdictSignalShift    = "SIGNAL_SHIFT"
	DGOVerdictNoData         = "NO_DATA"
)

// BayerChannelDGOStats holds per-CFA-channel (R/Gr/Gb/B) shadow & highlight metrics.
type BayerChannelDGOStats struct {
	Channel        string  `json:"channel"`
	Mean           float64 `json:"mean_adu"`
	StdDev         float64 `json:"stddev_adu"`
	Min            uint16  `json:"min_adu"`
	Max            uint16  `json:"max_adu"`
	BlackFloor     float64 `json:"black_floor_adu"`
	DarkNoiseSigma float64 `json:"dark_noise_sigma"`
	P999           uint16  `json:"p999_adu"`
	ClipPct        float64 `json:"clip_pct"`
}

// BayerDGOStats captures shadow read-noise, highlight saturation headroom, and
// odd/even row & column interleaving gain ratios for Single-Stream DGO detection.
type BayerDGOStats struct {
	Width           uint32                  `json:"width"`
	Height          uint32                  `json:"height"`
	Pitch           uint32                  `json:"pitch"`
	SampledPixels   uint64                  `json:"sampled_pixels"`
	BitDepthHint    int                     `json:"bit_depth_hint"`
	BlackRefADU     float64                 `json:"black_ref_adu"`
	ClipThreshold   uint16                  `json:"clip_threshold_adu"`
	Min             uint16                  `json:"min_adu"`
	Max             uint16                  `json:"max_adu"`
	Mean            float64                 `json:"mean_adu"`
	MeanNet         float64                 `json:"mean_net_adu"`
	StdDev          float64                 `json:"stddev_adu"`
	P01             uint16                  `json:"p01_adu"`
	P50             uint16                  `json:"p50_adu"`
	P99             uint16                  `json:"p99_adu"`
	P999            uint16                  `json:"p999_adu"`
	DarkFloor       float64                 `json:"dark_floor_adu"`
	DarkNoiseSigma  float64                 `json:"dark_noise_sigma"`
	ClipCount       uint64                  `json:"clip_count"`
	ClipPct         float64                 `json:"clip_pct"`
	RowPairRatio    float64                 `json:"row_pair_ratio"`
	ColPairRatio    float64                 `json:"col_pair_ratio"`
	GrGbRatio       float64                 `json:"gr_gb_ratio"`
	OddEvenRowRatio float64                 `json:"odd_even_row_ratio"`
	OddEvenColRatio float64                 `json:"odd_even_col_ratio"`
	Channels        [4]BayerChannelDGOStats `json:"channels"`
}

// FrameIntegrityReport detects row corruption, black bands, rail clipping, or
// truncated EOF frames during timing overclocking or experimental register scans.
type FrameIntegrityReport struct {
	Clean             bool     `json:"clean"`
	GeometryOK        bool     `json:"geometry_ok"`
	Width             uint32   `json:"width"`
	Height            uint32   `json:"height"`
	ZeroRows          int      `json:"zero_rows"`
	BlackBandRows     int      `json:"black_band_rows"`
	SaturatedRailRows int      `json:"saturated_rail_rows"`
	TrailingDeadRows  int      `json:"trailing_dead_rows"`
	OutOfRangeRows    int      `json:"out_of_range_rows"`
	MedianRowMean     float64  `json:"median_row_mean"`
	Issues            []string `json:"issues,omitempty"`
}

// DGOClassification summarizes the single-stream DGO verdict for one candidate step.
type DGOClassification struct {
	Verdict             string  `json:"verdict"`
	Score               int     `json:"score"`
	NoiseRatioVsLCG     float64 `json:"noise_ratio_vs_lcg,omitempty"`
	HighlightRatioVsLCG float64 `json:"highlight_ratio_vs_lcg,omitempty"`
	MeanNetRatioVsLCG   float64 `json:"mean_net_ratio_vs_lcg,omitempty"`
	OddEvenRowRatio     float64 `json:"odd_even_row_ratio,omitempty"`
	OddEvenColRatio     float64 `json:"odd_even_col_ratio,omitempty"`
	ClipPctDeltaVsLCG   float64 `json:"clip_pct_delta_vs_lcg,omitempty"`
	Reason              string  `json:"reason"`
}

func symGainRatio(a, b float64) float64 {
	if a <= 10.0 || b <= 10.0 {
		return 1.0
	}
	if a >= b {
		return a / b
	}
	return b / a
}

// AnalyzeBayerDGO computes fast, exact (or odd-macro-strided for >8 MP frames)
// Bayer per-channel shadow noise σ, highlight p99.9 / clip %, and odd-vs-even
// row/column gain ratios over a 16-bit LE unpacked RAW Bayer frame.
func AnalyzeBayerDGO(raw []byte, width, height, pitch uint32, hintBits int) (*BayerDGOStats, error) {
	if width < 2 || height < 2 {
		return nil, fmt.Errorf("invalid Bayer frame dimensions %dx%d (need >= 2x2)", width, height)
	}
	rowBytes := uint64(width) * 2
	if uint64(pitch) < rowBytes {
		return nil, fmt.Errorf("pitch %d < width*2 (%d)", pitch, rowBytes)
	}
	need := uint64(pitch) * uint64(height)
	if uint64(len(raw)) < need {
		return nil, fmt.Errorf("raw buffer too short: got %dB, need >= %dB", len(raw), need)
	}

	// Use an ODD macro-block stride (1 or 3) so even/odd Bayer macro-rows and
	// macro-columns ((y/2)&1, (x/2)&1) remain symmetrically sampled on 45 MP frames.
	macroStep := uint32(1)
	if uint64(width)*uint64(height) > 8_000_000 {
		macroStep = 3
	}

	histAll := make([]uint64, 65536)
	var histCh [4][]uint64
	for c := 0; c < 4; c++ {
		histCh[c] = make([]uint64, 65536)
	}

	var sumAll, sumSqAll float64
	var chSum, chSumSq [4]float64
	var chCnt [4]uint64
	chMin := [4]uint16{65535, 65535, 65535, 65535}
	chMax := [4]uint16{0, 0, 0, 0}
	minAll := uint16(65535)
	maxAll := uint16(0)
	var sampled uint64

	var rowPairSum [2]float64
	var rowPairCnt [2]uint64
	var colPairSum [2]float64
	var colPairCnt [2]uint64

	// Tile grid for localized shadow patch selection (immune to bright highlights in same frame).
	tileSize := uint32(32)
	for tileSize > 4 && (width/tileSize < 2 || height/tileSize < 2) {
		tileSize /= 2
	}
	if tileSize < 4 {
		tileSize = 4
	}
	tileCols := (width + tileSize - 1) / tileSize
	tileRows := (height + tileSize - 1) / tileSize
	type tileAcc struct {
		sum       float64
		cnt       uint64
		hDiffSq   [4]float64
		hDiffCnt  [4]uint64
		vDiffSq   [4]float64
		vDiffCnt  [4]uint64
		nonZeroPx uint64
	}
	tiles := make([]tileAcc, int(tileCols*tileRows))

	pxAt := func(x, y uint32) uint16 {
		off := int(uint64(y)*uint64(pitch)) + int(x)*2
		return binary.LittleEndian.Uint16(raw[off : off+2])
	}

	macroH := height / 2
	macroW := width / 2
	for my := uint32(0); my < macroH; my += macroStep {
		rp := my & 1
		for dy := uint32(0); dy < 2; dy++ {
			y := my*2 + dy
			ty := y / tileSize
			rowOff := int(uint64(y) * uint64(pitch))
			yPhase := (y & 1) << 1
			for mx := uint32(0); mx < macroW; mx += macroStep {
				cp := mx & 1
				for dx := uint32(0); dx < 2; dx++ {
					x := mx*2 + dx
					v := binary.LittleEndian.Uint16(raw[rowOff+int(x)*2 : rowOff+int(x)*2+2])
					ph := yPhase | (x & 1)
					fv := float64(v)

					histAll[v]++
					histCh[ph][v]++
					sumAll += fv
					sumSqAll += fv * fv
					sampled++
					if v < minAll {
						minAll = v
					}
					if v > maxAll {
						maxAll = v
					}

					chSum[ph] += fv
					chSumSq[ph] += fv * fv
					chCnt[ph]++
					if v < chMin[ph] {
						chMin[ph] = v
					}
					if v > chMax[ph] {
						chMax[ph] = v
					}

					rowPairSum[rp] += fv
					rowPairCnt[rp]++
					colPairSum[cp] += fv
					colPairCnt[cp]++

					tx := x / tileSize
					t := &tiles[ty*tileCols+tx]
					t.sum += fv
					t.cnt++
					if v > 0 {
						t.nonZeroPx++
					}
					// Same-channel local neighbor differences inside tile boundaries.
					if x+2 < width && (x+2)/tileSize == tx {
						d := float64(pxAt(x+2, y)) - fv
						t.hDiffSq[ph] += d * d
						t.hDiffCnt[ph]++
					}
					if y+2 < height && (y+2)/tileSize == ty {
						d := float64(pxAt(x, y+2)) - fv
						t.vDiffSq[ph] += d * d
						t.vDiffCnt[ph]++
					}
				}
			}
		}
	}

	if sampled == 0 {
		return nil, fmt.Errorf("no pixels sampled from %dx%d Bayer frame", width, height)
	}

	fn := float64(sampled)
	meanAll := sumAll / fn
	varAll := (sumSqAll / fn) - (meanAll * meanAll)
	if varAll < 0 {
		varAll = 0
	}

	bitDepth := 16
	blackRef := 0.0
	clipThresh := uint16(65535)
	switch {
	case hintBits == 14 && maxAll <= 16383:
		bitDepth = 14
		blackRef = 1008.0
		clipThresh = 16383
	case hintBits == 12 && maxAll <= 4095:
		bitDepth = 12
		blackRef = 252.0
		clipThresh = 4095
	case maxAll <= 4095:
		bitDepth = 12
		blackRef = 252.0
		clipThresh = 4095
	case maxAll <= 16383:
		bitDepth = 14
		blackRef = 1008.0
		clipThresh = 16383
	}

	histPercentile := func(h []uint64, total uint64, p float64, fallback uint16) uint16 {
		if total == 0 {
			return fallback
		}
		target := uint64(math.Floor(p * float64(total-1)))
		var acc uint64
		for val := 0; val < 65536; val++ {
			acc += h[val]
			if acc > target {
				return uint16(val)
			}
		}
		return fallback
	}

	var clipCnt uint64
	for v := int(clipThresh); v < 65536; v++ {
		clipCnt += histAll[v]
	}

	// Select darkest 25% of non-empty tiles (preferring non-dead tiles when present)
	// to isolate true shadow noise σ even on high-contrast scenes.
	type rankedTile struct {
		idx  int
		mean float64
	}
	var nonDead, allValid []rankedTile
	for i := range tiles {
		if tiles[i].cnt == 0 {
			continue
		}
		rt := rankedTile{idx: i, mean: tiles[i].sum / float64(tiles[i].cnt)}
		allValid = append(allValid, rt)
		if tiles[i].nonZeroPx > 0 {
			nonDead = append(nonDead, rt)
		}
	}
	pool := nonDead
	if len(pool) == 0 {
		pool = allValid
	}
	sort.Slice(pool, func(i, j int) bool { return pool[i].mean < pool[j].mean })
	take := len(pool) / 4
	if take < 1 && len(pool) > 0 {
		take = 1
	}

	var hSqSum, vSqSum [4]float64
	var hCntSum, vCntSum [4]uint64
	for i := 0; i < take; i++ {
		t := &tiles[pool[i].idx]
		for c := 0; c < 4; c++ {
			hSqSum[c] += t.hDiffSq[c]
			hCntSum[c] += t.hDiffCnt[c]
			vSqSum[c] += t.vDiffSq[c]
			vCntSum[c] += t.vDiffCnt[c]
		}
	}

	// Choose the smaller of horizontal vs vertical local same-channel difference σ
	// so 1D gradients or row/column interleaving never inflate the shadow noise floor.
	calcSigma := func(hSq float64, hCnt uint64, vSq float64, vCnt uint64, fallback float64) float64 {
		haveH := hCnt > 0
		haveV := vCnt > 0
		if !haveH && !haveV {
			return fallback
		}
		var hs, vs float64
		if haveH {
			hs = math.Sqrt(hSq / (2.0 * float64(hCnt)))
		}
		if haveV {
			vs = math.Sqrt(vSq / (2.0 * float64(vCnt)))
		}
		if haveH && haveV {
			if hs < vs {
				return hs
			}
			return vs
		}
		if haveH {
			return hs
		}
		return vs
	}

	chNames := [4]string{"R", "Gr", "Gb", "B"}
	var channels [4]BayerChannelDGOStats
	var totHSq, totVSq float64
	var totHCnt, totVCnt uint64
	for c := 0; c < 4; c++ {
		totHSq += hSqSum[c]
		totHCnt += hCntSum[c]
		totVSq += vSqSum[c]
		totVCnt += vCntSum[c]

		var cm, cstd, cclip float64
		if chCnt[c] > 0 {
			cm = chSum[c] / float64(chCnt[c])
			cv := (chSumSq[c] / float64(chCnt[c])) - (cm * cm)
			if cv < 0 {
				cv = 0
			}
			cstd = math.Sqrt(cv)
			var cc uint64
			for v := int(clipThresh); v < 65536; v++ {
				cc += histCh[c][v]
			}
			cclip = 100.0 * float64(cc) / float64(chCnt[c])
		}
		channels[c] = BayerChannelDGOStats{
			Channel:        chNames[c],
			Mean:           cm,
			StdDev:         cstd,
			Min:            chMin[c],
			Max:            chMax[c],
			BlackFloor:     float64(histPercentile(histCh[c], chCnt[c], 0.01, chMin[c])),
			DarkNoiseSigma: calcSigma(hSqSum[c], hCntSum[c], vSqSum[c], vCntSum[c], cstd),
			P999:           histPercentile(histCh[c], chCnt[c], 0.999, chMax[c]),
			ClipPct:        cclip,
		}
	}

	darkSigma := calcSigma(totHSq, totHCnt, totVSq, totVCnt, math.Sqrt(varAll))

	// Odd-vs-Even Bayer macro-row, macro-col, and Gr/Gb ratios (net of blackRef).
	var rpEvenNet, rpOddNet, cpEvenNet, cpOddNet float64
	if rowPairCnt[0] > 0 {
		rpEvenNet = (rowPairSum[0] / float64(rowPairCnt[0])) - blackRef
	}
	if rowPairCnt[1] > 0 {
		rpOddNet = (rowPairSum[1] / float64(rowPairCnt[1])) - blackRef
	}
	if colPairCnt[0] > 0 {
		cpEvenNet = (colPairSum[0] / float64(colPairCnt[0])) - blackRef
	}
	if colPairCnt[1] > 0 {
		cpOddNet = (colPairSum[1] / float64(colPairCnt[1])) - blackRef
	}
	rowPairRatio := symGainRatio(rpEvenNet, rpOddNet)
	colPairRatio := symGainRatio(cpEvenNet, cpOddNet)
	grGbRatio := symGainRatio(channels[1].Mean-blackRef, channels[2].Mean-blackRef)

	oddEvenRow := rowPairRatio
	if grGbRatio > oddEvenRow {
		oddEvenRow = grGbRatio
	}
	oddEvenCol := colPairRatio
	if grGbRatio > oddEvenCol {
		oddEvenCol = grGbRatio
	}

	p01 := histPercentile(histAll, sampled, 0.01, minAll)
	return &BayerDGOStats{
		Width:           width,
		Height:          height,
		Pitch:           pitch,
		SampledPixels:   sampled,
		BitDepthHint:    bitDepth,
		BlackRefADU:     blackRef,
		ClipThreshold:   clipThresh,
		Min:             minAll,
		Max:             maxAll,
		Mean:            meanAll,
		MeanNet:         meanAll - blackRef,
		StdDev:          math.Sqrt(varAll),
		P01:             p01,
		P50:             histPercentile(histAll, sampled, 0.50, minAll),
		P99:             histPercentile(histAll, sampled, 0.99, maxAll),
		P999:            histPercentile(histAll, sampled, 0.999, maxAll),
		DarkFloor:       float64(p01),
		DarkNoiseSigma:  darkSigma,
		ClipCount:       clipCnt,
		ClipPct:         100.0 * float64(clipCnt) / fn,
		RowPairRatio:    rowPairRatio,
		ColPairRatio:    colPairRatio,
		GrGbRatio:       grGbRatio,
		OddEvenRowRatio: oddEvenRow,
		OddEvenColRatio: oddEvenCol,
		Channels:        channels,
	}, nil
}

// AnalyzeFrameIntegrity scans every row of an unpacked 16-bit LE Bayer frame to
// detect SLVS-EC line truncation, zero/black bands, rail saturation, or geometry
// corruption caused by aggressive readout timing or invalid sensor states.
func AnalyzeFrameIntegrity(raw []byte, hdr RawBufHeader, baseHdr *RawBufHeader, maxValidADU uint16) *FrameIntegrityReport {
	rep := &FrameIntegrityReport{
		Clean:      true,
		GeometryOK: true,
		Width:      hdr.Width,
		Height:     hdr.Height,
	}
	if baseHdr != nil {
		if hdr.Width != baseHdr.Width || hdr.Height != baseHdr.Height || hdr.Format != baseHdr.Format {
			rep.GeometryOK = false
			rep.Clean = false
			rep.Issues = append(rep.Issues, fmt.Sprintf("geometry/format mismatch: got %dx%d fmt=%d want %dx%d fmt=%d",
				hdr.Width, hdr.Height, hdr.Format, baseHdr.Width, baseHdr.Height, baseHdr.Format))
		}
	}
	if hdr.Width == 0 || hdr.Height == 0 || uint64(hdr.Pitch) < uint64(hdr.Width)*2 || uint64(len(raw)) < uint64(hdr.Pitch)*uint64(hdr.Height) {
		rep.GeometryOK = false
		rep.Clean = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("truncated buffer: len=%dB for %dx%d pitch=%d", len(raw), hdr.Width, hdr.Height, hdr.Pitch))
		return rep
	}

	xStep := uint32(1)
	if hdr.Width > 512 {
		xStep = hdr.Width / 256
		if xStep < 1 {
			xStep = 1
		}
	}

	rowMeans := make([]float64, hdr.Height)
	rowZeroFrac := make([]float64, hdr.Height)
	rowSatFrac := make([]float64, hdr.Height)
	rowOutOfRange := make([]bool, hdr.Height)

	for y := uint32(0); y < hdr.Height; y++ {
		rowOff := int(uint64(y) * uint64(hdr.Pitch))
		var sum float64
		var cnt, zeros, sats uint32
		var oor bool
		for x := uint32(0); x < hdr.Width; x += xStep {
			v := binary.LittleEndian.Uint16(raw[rowOff+int(x)*2 : rowOff+int(x)*2+2])
			sum += float64(v)
			cnt++
			if v == 0 {
				zeros++
			}
			if v == 0xffff {
				sats++
			}
			if maxValidADU > 0 && v > maxValidADU {
				oor = true
			}
		}
		if cnt > 0 {
			rowMeans[y] = sum / float64(cnt)
			rowZeroFrac[y] = float64(zeros) / float64(cnt)
			rowSatFrac[y] = float64(sats) / float64(cnt)
		}
		rowOutOfRange[y] = oor
	}

	sortedMeans := append([]float64(nil), rowMeans...)
	sort.Float64s(sortedMeans)
	medMean := sortedMeans[len(sortedMeans)/2]
	rep.MedianRowMean = medMean

	for y := uint32(0); y < hdr.Height; y++ {
		if rowZeroFrac[y] >= 0.95 {
			rep.ZeroRows++
		} else if medMean >= 100.0 && rowMeans[y] < 0.35*medMean {
			rep.BlackBandRows++
		}
		if rowSatFrac[y] >= 0.95 {
			rep.SaturatedRailRows++
		}
		if rowOutOfRange[y] {
			rep.OutOfRangeRows++
		}
	}

	// Count trailing dead/zero/black-band rows at the bottom of the frame (EOF drop signature).
	for y := int(hdr.Height) - 1; y >= 0; y-- {
		if rowZeroFrac[y] >= 0.95 || (medMean >= 100.0 && rowMeans[y] < 0.25*medMean) {
			rep.TrailingDeadRows++
		} else {
			break
		}
	}

	if rep.ZeroRows > 0 {
		rep.Clean = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d all-zero row(s)", rep.ZeroRows))
	}
	if rep.BlackBandRows > 0 {
		rep.Clean = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d black-band row(s) (<35%% of median %.1f)", rep.BlackBandRows, medMean))
	}
	if rep.TrailingDeadRows > 0 {
		rep.Clean = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d trailing dead row(s) at EOF", rep.TrailingDeadRows))
	}
	if rep.SaturatedRailRows > 0 {
		rep.Clean = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d saturated 0xFFFF rail row(s)", rep.SaturatedRailRows))
	}
	if rep.OutOfRangeRows > 0 {
		rep.Clean = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d row(s) exceed max valid ADU %d", rep.OutOfRangeRows, maxValidADU))
	}
	return rep
}

func dgoVerdictScore(verdict string) int {
	switch verdict {
	case DGOVerdictFusedDGO:
		return 100
	case DGOVerdictInterleavedDGO:
		return 95
	case DGOVerdictFormatChange:
		return 70
	case DGOVerdictSignalShift:
		return 40
	case DGOVerdictStockHCG:
		return 20
	case DGOVerdictStockLCG:
		return 10
	case DGOVerdictNoData:
		return 5
	case DGOVerdictLinkErr:
		return 0
	default:
		return 1
	}
}

// ClassifySingleStreamDGO evaluates one candidate frame against Base-LCG and
// Base-HCG reference captures plus SLVS-EC/MIPI link error deltas.
func ClassifySingleStreamDGO(baseLCG, baseHCG, cand *BayerDGOStats, integrity *FrameIntegrityReport, linkErrDelta uint64) DGOClassification {
	if linkErrDelta > 0 {
		return DGOClassification{
			Verdict: DGOVerdictLinkErr,
			Score:   dgoVerdictScore(DGOVerdictLinkErr),
			Reason:  fmt.Sprintf("SLVS-EC/MIPI link error counters incremented (+%d)", linkErrDelta),
		}
	}
	if integrity != nil && !integrity.Clean {
		return DGOClassification{
			Verdict: DGOVerdictLinkErr,
			Score:   dgoVerdictScore(DGOVerdictLinkErr),
			Reason:  fmt.Sprintf("frame integrity failure: %s", strings.Join(integrity.Issues, "; ")),
		}
	}
	if cand == nil {
		return DGOClassification{
			Verdict: DGOVerdictNoData,
			Score:   dgoVerdictScore(DGOVerdictNoData),
			Reason:  "no unpacked Bayer pixel statistics available",
		}
	}

	res := DGOClassification{
		OddEvenRowRatio: cand.OddEvenRowRatio,
		OddEvenColRatio: cand.OddEvenColRatio,
	}
	if baseLCG != nil {
		if baseLCG.DarkNoiseSigma > 1e-6 {
			res.NoiseRatioVsLCG = cand.DarkNoiseSigma / baseLCG.DarkNoiseSigma
		}
		if baseLCG.P999 > 0 {
			res.HighlightRatioVsLCG = float64(cand.P999) / float64(baseLCG.P999)
		}
		if baseLCG.MeanNet > 10.0 {
			res.MeanNetRatioVsLCG = cand.MeanNet / baseLCG.MeanNet
		}
		res.ClipPctDeltaVsLCG = cand.ClipPct - baseLCG.ClipPct
	}

	// 1. Interleaved DOL/DGO check (odd vs even row-pair / col-pair / Gr-Gb > 1.15x).
	baseRowR, baseColR := 1.0, 1.0
	if baseLCG != nil {
		if baseLCG.OddEvenRowRatio > 1.0 {
			baseRowR = baseLCG.OddEvenRowRatio
		}
		if baseLCG.OddEvenColRatio > 1.0 {
			baseColR = baseLCG.OddEvenColRatio
		}
	}
	if (cand.OddEvenRowRatio > 1.15 && cand.OddEvenRowRatio > baseRowR*1.10) ||
		(cand.OddEvenColRatio > 1.15 && cand.OddEvenColRatio > baseColR*1.10) {
		res.Verdict = DGOVerdictInterleavedDGO
		res.Score = dgoVerdictScore(res.Verdict)
		res.Reason = fmt.Sprintf("interleaved odd/even gain divergence detected (row=%.3fx, col=%.3fx, gr/gb=%.3fx)",
			cand.OddEvenRowRatio, cand.OddEvenColRatio, cand.GrGbRatio)
		return res
	}

	if baseLCG == nil {
		res.Verdict = DGOVerdictStockLCG
		res.Score = dgoVerdictScore(res.Verdict)
		res.Reason = "captured cleanly without baseline comparison"
		return res
	}

	// 2. Fused Single-Stream DGO check:
	//    Shadow noise drops toward Base-HCG (<= 0.65 * sigma_LCG) while highlight
	//    headroom stays near Base-LCG (>= 0.85 * p999_LCG) without raw-HCG hard clipping.
	notHCGClipped := true
	if baseHCG != nil && baseHCG.ClipPct > baseLCG.ClipPct+2.0 {
		midClip := baseLCG.ClipPct + 0.5*(baseHCG.ClipPct-baseLCG.ClipPct)
		if cand.ClipPct >= midClip {
			notHCGClipped = false
		}
	} else if res.ClipPctDeltaVsLCG > 5.0 && res.MeanNetRatioVsLCG > 1.8 {
		notHCGClipped = false
	}
	if res.NoiseRatioVsLCG > 0 && res.NoiseRatioVsLCG <= 0.65 && res.HighlightRatioVsLCG >= 0.85 && notHCGClipped {
		res.Verdict = DGOVerdictFusedDGO
		res.Score = dgoVerdictScore(res.Verdict)
		res.Reason = fmt.Sprintf("fused dual-gain signature: shadow noise %.3fx LCG (%.2f vs %.2f), highlight p99.9 %.3fx LCG (%d vs %d), clip=%.3f%%",
			res.NoiseRatioVsLCG, cand.DarkNoiseSigma, baseLCG.DarkNoiseSigma,
			res.HighlightRatioVsLCG, cand.P999, baseLCG.P999, cand.ClipPct)
		return res
	}

	// 3. Pure Stock HCG check (either raw high-gain clipped HCG OR normalized low-headroom HCG).
	if baseHCG != nil {
		// Case A: raw HCG with highlight clipping or linear high-gain jump matching Base-HCG.
		if baseHCG.ClipPct > baseLCG.ClipPct+2.0 {
			midClip := baseLCG.ClipPct + 0.5*(baseHCG.ClipPct-baseLCG.ClipPct)
			if cand.ClipPct >= midClip {
				res.Verdict = DGOVerdictStockHCG
				res.Score = dgoVerdictScore(res.Verdict)
				res.Reason = fmt.Sprintf("matches Base-HCG highlight-clipped high-gain response (clip %.2f%% vs HCG %.2f%%, LCG %.2f%%)",
					cand.ClipPct, baseHCG.ClipPct, baseLCG.ClipPct)
				return res
			}
		} else if baseHCG.MeanNet > baseLCG.MeanNet*1.40 && baseHCG.MeanNet > 10.0 {
			rToHCG := cand.MeanNet / baseHCG.MeanNet
			if rToHCG >= 0.75 && rToHCG <= 1.25 && math.Abs(cand.MeanNet-baseHCG.MeanNet) < math.Abs(cand.MeanNet-baseLCG.MeanNet) {
				res.Verdict = DGOVerdictStockHCG
				res.Score = dgoVerdictScore(res.Verdict)
				res.Reason = fmt.Sprintf("matches Base-HCG high-gain response (mean_net %.1f vs HCG %.1f, clip %.2f%% vs %.2f%%)",
					cand.MeanNet, baseHCG.MeanNet, cand.ClipPct, baseHCG.ClipPct)
				return res
			}
		}
		// Case B: gain-normalized HCG with low dark noise AND reduced highlight ceiling (< 0.85 * p999_LCG).
		if res.NoiseRatioVsLCG > 0 && res.NoiseRatioVsLCG <= 0.65 && res.HighlightRatioVsLCG < 0.85 {
			res.Verdict = DGOVerdictStockHCG
			res.Score = dgoVerdictScore(res.Verdict)
			res.Reason = fmt.Sprintf("matches Base-HCG low-noise / reduced-headroom profile (noise=%.3fx, p99.9=%.3fx LCG)",
				res.NoiseRatioVsLCG, res.HighlightRatioVsLCG)
			return res
		}
	} else if res.NoiseRatioVsLCG > 0 && res.NoiseRatioVsLCG <= 0.65 && res.HighlightRatioVsLCG < 0.85 {
		res.Verdict = DGOVerdictStockHCG
		res.Score = dgoVerdictScore(res.Verdict)
		res.Reason = fmt.Sprintf("HCG-like low shadow noise (%.3fx) with reduced highlight headroom (p99.9=%.3fx LCG)",
			res.NoiseRatioVsLCG, res.HighlightRatioVsLCG)
		return res
	}

	// 4. Clean format / bit-depth / black-level shift with 0 link errors.
	if cand.BitDepthHint != baseLCG.BitDepthHint || cand.Width != baseLCG.Width || cand.Height != baseLCG.Height ||
		math.Abs(cand.DarkFloor-baseLCG.DarkFloor) > 120.0 {
		res.Verdict = DGOVerdictFormatChange
		res.Score = dgoVerdictScore(res.Verdict)
		res.Reason = fmt.Sprintf("clean format/black-level shift (bits %d->%d, geom %dx%d->%dx%d, floor %.1f->%.1f, 0 link errs)",
			baseLCG.BitDepthHint, cand.BitDepthHint, baseLCG.Width, baseLCG.Height, cand.Width, cand.Height, baseLCG.DarkFloor, cand.DarkFloor)
		return res
	}

	// 5. Stock LCG baseline match.
	meanNearLCG := res.MeanNetRatioVsLCG == 0 || (res.MeanNetRatioVsLCG >= 0.85 && res.MeanNetRatioVsLCG <= 1.15)
	noiseNearLCG := res.NoiseRatioVsLCG == 0 || (res.NoiseRatioVsLCG > 0.70 && res.NoiseRatioVsLCG < 1.35)
	hlNearLCG := res.HighlightRatioVsLCG == 0 || (res.HighlightRatioVsLCG >= 0.85 && res.HighlightRatioVsLCG <= 1.15)
	if meanNearLCG && noiseNearLCG && hlNearLCG && math.Abs(res.ClipPctDeltaVsLCG) <= 2.0 {
		res.Verdict = DGOVerdictStockLCG
		res.Score = dgoVerdictScore(res.Verdict)
		res.Reason = fmt.Sprintf("matches Base-LCG baseline (noise=%.3fx, p99.9=%.3fx, mean_net=%.3fx)",
			res.NoiseRatioVsLCG, res.HighlightRatioVsLCG, res.MeanNetRatioVsLCG)
		return res
	}

	res.Verdict = DGOVerdictSignalShift
	res.Score = dgoVerdictScore(res.Verdict)
	res.Reason = fmt.Sprintf("non-DGO signal/noise shift (noise=%.3fx, p99.9=%.3fx, mean_net=%.3fx, clipΔ=%+.2f%%)",
		res.NoiseRatioVsLCG, res.HighlightRatioVsLCG, res.MeanNetRatioVsLCG, res.ClipPctDeltaVsLCG)
	return res
}

// ============================================================================
// Candidate Specification & Timing Delta Parsers
// ============================================================================

// DGOCandidate defines one IMX609 SPI8 register/value probe point for dgo-single-scan.
type DGOCandidate struct {
	Reg       uint16 `json:"reg"`
	RegHex    string `json:"reg_hex"`
	Val       uint8  `json:"val"`
	ValHex    string `json:"val_hex"`
	Mask      uint8  `json:"mask"`
	MaskHex   string `json:"mask_hex"`
	Name      string `json:"name,omitempty"`
	Rationale string `json:"rationale,omitempty"`
}

// ParseCustomDGORegs parses `--regs "0x0084:0x04,0x08;0x0085/0x0f:0x01,0x02"`
// into a flat list of DGOCandidate entries.
func ParseCustomDGORegs(spec string) ([]DGOCandidate, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty --regs specification")
	}
	var out []DGOCandidate
	// Support ';' separating distinct register groups, or single "reg:v1,v2" group.
	groups := strings.Split(spec, ";")
	for _, grp := range groups {
		grp = strings.TrimSpace(grp)
		if grp == "" {
			continue
		}
		kv := strings.SplitN(grp, ":", 2)
		if len(kv) != 2 {
			return nil, fmt.Errorf("invalid --regs entry %q (want REG[/MASK]:VAL[,VAL...])", grp)
		}
		regPart := strings.TrimSpace(kv[0])
		mask := uint8(0xff)
		if slash := strings.IndexByte(regPart, '/'); slash >= 0 {
			mv, err := strconv.ParseUint(strings.TrimSpace(regPart[slash+1:]), 0, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid mask in %q: %w", grp, err)
			}
			if mv != 0 {
				mask = uint8(mv)
			}
			regPart = strings.TrimSpace(regPart[:slash])
		}
		rv, err := strconv.ParseUint(regPart, 0, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid register address in %q: %w", grp, err)
		}
		reg := uint16(rv)
		valTokens := strings.Split(kv[1], ",")
		var added int
		for _, vt := range valTokens {
			vt = strings.TrimSpace(vt)
			if vt == "" {
				continue
			}
			vv, err := strconv.ParseUint(vt, 0, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid byte value %q for reg 0x%04x: %w", vt, reg, err)
			}
			name, _ := DescribeIMX609Reg(reg, uint8(vv))
			out = append(out, DGOCandidate{
				Reg:       reg,
				RegHex:    fmt.Sprintf("0x%04x", reg),
				Val:       uint8(vv),
				ValHex:    fmt.Sprintf("0x%02x", vv),
				Mask:      mask,
				MaskHex:   fmt.Sprintf("0x%02x", mask),
				Name:      name,
				Rationale: "custom user --regs probe",
			})
			added++
		}
		if added == 0 {
			return nil, fmt.Errorf("register 0x%04x has no values in %q", reg, grp)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no candidates parsed from --regs %q", spec)
	}
	return out, nil
}

// TimingDelta represents one relative percentage (e.g. -5%) or absolute tick step.
type TimingDelta struct {
	Raw       string  `json:"raw"`
	IsPercent bool    `json:"is_percent"`
	Value     float64 `json:"value"`
}

// ParseTimingDeltas parses comma-separated timing deltas such as "-2%,-5%,-8%,-12%,-15%"
// or absolute tick deltas such as "-16,-32,-64".
func ParseTimingDeltas(spec string) ([]TimingDelta, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty --deltas list")
	}
	var out []TimingDelta
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		isPct := strings.HasSuffix(tok, "%")
		numStr := strings.TrimSpace(strings.TrimSuffix(tok, "%"))
		v, err := strconv.ParseFloat(numStr, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("invalid timing delta %q", tok)
		}
		if isPct && (v <= -90.0 || v > 100.0) {
			return nil, fmt.Errorf("timing delta %q out of safe range (-90%%..+100%%)", tok)
		}
		out = append(out, TimingDelta{
			Raw:       tok,
			IsPercent: isPct,
			Value:     v,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no deltas parsed from %q", spec)
	}
	return out, nil
}

// ApplyTimingDelta computes a sanity-clamped target tick count from base + delta.
// Never returns 0; enforces [minFloor, maxCeil] bounds so a bad delta cannot zero a TG/HMAX reg.
func ApplyTimingDelta(base uint32, d TimingDelta, minFloor, maxCeil uint32) (target uint32, clamped bool, err error) {
	if base == 0 {
		return 0, false, fmt.Errorf("baseline timing register is 0; cannot apply delta %s", d.Raw)
	}
	if minFloor == 0 {
		minFloor = 1
	}
	var rawTarget float64
	if d.IsPercent {
		rawTarget = math.Round(float64(base) * (1.0 + d.Value/100.0))
	} else {
		rawTarget = math.Round(float64(base) + d.Value)
	}
	if rawTarget < 1 {
		return minFloor, true, nil
	}
	t := uint32(rawTarget)
	if t < minFloor {
		return minFloor, true, nil
	}
	if maxCeil > 0 && t > maxCeil {
		return maxCeil, true, nil
	}
	return t, false, nil
}

// ============================================================================
// IMX609 Mode Timing Table & Idle-Tick ("空 ticks") Budget Calculator
// ============================================================================

// IMX609ModeSpec summarizes one binary-verified Z 8 v3.12 IMX609 readout mode.
type IMX609ModeSpec struct {
	ModeID                uint32  `json:"mode_id"`
	Name                  string  `json:"name"`
	ActiveWidth           uint32  `json:"active_width"`
	ActiveHeight          uint32  `json:"active_height"`
	ActiveHLines          uint32  `json:"active_h_lines"`
	RowsPerH              uint32  `json:"rows_per_h"`
	OBAndDummyHLines      uint32  `json:"ob_and_dummy_h_lines"`
	BitDepth              int     `json:"bit_depth"`
	DualStream            bool    `json:"dual_stream"`
	SLVSECLanes           int     `json:"slvs_ec_lanes"`
	LaneRateGbps          float64 `json:"lane_rate_gbps"`
	ClockHz               uint64  `json:"clock_hz"`
	HMAXTicks             uint32  `json:"hmax_ticks"`
	VMAXLines             uint32  `json:"vmax_lines"`
	LinePeriodUs          float64 `json:"line_period_us"`
	ReadoutMs             float64 `json:"readout_ms"`
	NominalFPS            float64 `json:"nominal_fps"`
	MinSLVSECHTicks       uint32  `json:"min_slvs_ec_h_ticks"`
	FastestKnown14bHTicks uint32  `json:"fastest_known_14b_h_ticks"`
	FastestKnown12bHTicks uint32  `json:"fastest_known_12b_h_ticks"`
	Notes                 string  `json:"notes,omitempty"`
}

// TimingBudgetAnalysis quantifies active rolling-shutter readout time, idle H-ticks
// ("空 H-ticks"), idle V-blank lines ("空 V-ticks"), and safe speedup headroom.
type TimingBudgetAnalysis struct {
	ModeID                  uint32  `json:"mode_id"`
	ModeName                string  `json:"mode_name"`
	BitDepth                int     `json:"bit_depth"`
	DualStream              bool    `json:"dual_stream"`
	ClockHz                 uint64  `json:"clock_hz"`
	MeasuredVDPeriodUs      float64 `json:"measured_vd_period_us"`
	MeasuredSOFToEOFUs      float64 `json:"measured_sof_to_eof_us"`
	MeasuredVBlankUs        float64 `json:"measured_vblank_us"`
	LinePeriodUs            float64 `json:"line_period_us"`
	LinePeriodTicks         uint32  `json:"line_period_ticks"`
	ActiveReadoutMs         float64 `json:"active_readout_ms"`
	ActiveReadoutInvSec     float64 `json:"active_readout_inv_sec"`
	FramePeriodMs           float64 `json:"frame_period_ms"`
	MeasuredFPS             float64 `json:"measured_fps"`
	SLVSECMinHTicks         uint32  `json:"slvs_ec_min_h_ticks"`
	FastestRefHTicks        uint32  `json:"fastest_ref_h_ticks"`
	IdleHTicksVsSLVSEC      int32   `json:"idle_h_ticks_vs_slvs_ec"`
	IdleHPctVsSLVSEC        float64 `json:"idle_h_pct_vs_slvs_ec"`
	IdleHTicksVsFastest     int32   `json:"idle_h_ticks_vs_fastest"`
	IdleHPctVsFastest       float64 `json:"idle_h_pct_vs_fastest"`
	TotalVLines             uint32  `json:"total_v_lines"`
	ActivePlusOBLines       uint32  `json:"active_plus_ob_lines"`
	IdleVBlankLines         int32   `json:"idle_vblank_lines"`
	IdleVBlankMs            float64 `json:"idle_vblank_ms"`
	IdleVBlankPct           float64 `json:"idle_vblank_pct"`
	EstMaxReadoutSpeedupPct float64 `json:"est_max_readout_speedup_pct"`
	EstMinReadoutMs         float64 `json:"est_min_readout_ms"`
	EstMaxFPSHeadroom       float64 `json:"est_max_fps_headroom"`
	BottleneckNote          string  `json:"bottleneck_note"`
}

// ============================================================================
// RE A/B/C Verified Z 8 v3.12 IMX609 Mode Table, Safe Profiles & Blacklist
// ============================================================================

const (
	IMX609INCKHz uint64 = 72_000_000 // 72.000 MHz verified SC2007 TG / IMX609 INCK

	// Verified SC2007 Timing Generator (TG) MMIO addresses (ch 0x0001 Master XHS/XVS).
	SC2007TGCh1HMAXAddr uint64 = 0x15083000 // [31:16]=HMAX-1, [15:0]=HMAX-1
	SC2007TGCh1VMAXAddr uint64 = 0x15083004 // VMAX period
	SC2007TGCh1AltHAddr uint64 = 0x1508300C // [31:16]=HMAX-1
	SC2007TGCh1TrigAddr uint64 = 0x15083020 // write 1 to latch shadow

	// Verified SC2007 SLVS-EC PHY/Link/CRC/ECC/FIFO error registers (Link 0 & Link 1).
	SC2007SLVSECL0GlobalErr uint64 = 0x15085024
	SC2007SLVSECL0ChanStat  uint64 = 0x15085108
	SC2007SLVSECL0ECCErr    uint64 = 0x15085110
	SC2007SLVSECL0LaneErr   uint64 = 0x15085118
	SC2007SLVSECL0FIFOErr   uint64 = 0x1508511C
	SC2007SLVSECL1GlobalErr uint64 = 0x15085424
	SC2007SLVSECL1ChanStat  uint64 = 0x15085508
	SC2007SLVSECL1ECCErr    uint64 = 0x15085510
	SC2007SLVSECL1LaneErr   uint64 = 0x15085518
	SC2007SLVSECL1FIFOErr   uint64 = 0x1508551C

	// Physical IMX609 minimum observed ADC HMAX floor (586 ticks @ 72 MHz = 8.139 us).
	IMX609MinSafeHMAXTicks uint32 = 586
)

// IMX609ModeTable holds the binary-verified Z 8 v3.12 23-mode IMX609 sensor timing matrix.
var IMX609ModeTable = []IMX609ModeSpec{
	{
		ModeID: 0, Name: "M0 Dual-Stream FX Still (14b) + LV (12b 120Hz)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 460, RowsPerH: 12, BitDepth: 14, DualStream: true,
		SLVSECLanes: 6, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 1024, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 120.0,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "12-row parallel stacked-DRAM scan (460H=3.744ms = 1/267s); Link0 6L LV + Link1 6L Still drain (~30ms)",
	},
	{
		ModeID: 1, Name: "M1 FX Full Still 14-bit Single-Stream (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 460, RowsPerH: 12, BitDepth: 14, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 2756, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 44.6,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "460H array scan (3.744ms) + 2296H 12L drain (~440H idle V-blank; up to ~53fps ceiling)",
	},
	{
		ModeID: 2, Name: "M2 FX Full Still 12-bit HSFC Single-Stream (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 460, RowsPerH: 12, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 2756, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 44.6,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "460H array scan (3.744ms) + 12b 12L drain (~13.0ms floor; up to ~60fps sensor ceiling)",
	},
	{
		ModeID: 3, Name: "M3 FX Full Still 14-bit Alt (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 460, RowsPerH: 12, BitDepth: 14, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 2756, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 44.6,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Shares slot 1 / trow 2 with M1",
	},
	{
		ModeID: 4, Name: "M4 FX Full Slow / Low-Noise 14-bit (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 460, RowsPerH: 12, BitDepth: 14, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 4696, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 26.2,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Huge ~1940H (15.8ms) padded V-blank vs M1 (061e=784 vs 1576)",
	},
	{
		ModeID: 5, Name: "M5 FX 8.3K 3:2 Open Gate 14-bit (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 1380, RowsPerH: 4, BitDepth: 14, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 808, VMAXLines: 2626, LinePeriodUs: 11.222, ReadoutMs: 15.49, NominalFPS: 33.9,
		MinSLVSECHTicks: 788, FastestKnown14bHTicks: 788, FastestKnown12bHTicks: 676,
		Notes: "1380H active (4r/H = 5520 rows); massive 1246H (13.98ms, 47.4%) idle V-blank",
	},
	{
		ModeID: 6, Name: "M6 FX 8.3K 3:2 Open Gate 12-bit (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 1380, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 808, VMAXLines: 2626, LinePeriodUs: 11.222, ReadoutMs: 15.49, NominalFPS: 33.9,
		MinSLVSECHTicks: 676, FastestKnown14bHTicks: 788, FastestKnown12bHTicks: 676,
		Notes: "132 idle H-ticks/line (16.3%) + 1246H (47.4%) idle V-blank -> up to 61.1fps Open Gate 60p!",
	},
	{
		ModeID: 7, Name: "M7 FX 8.3K 16:9 12-bit (8.3K60/30, 12L Split)",
		ActiveWidth: 8280, ActiveHeight: 4688, ActiveHLines: 1173, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 896, VMAXLines: 1252, LinePeriodUs: 12.444, ReadoutMs: 14.60, NominalFPS: 64.2,
		MinSLVSECHTicks: 676, FastestKnown14bHTicks: 808, FastestKnown12bHTicks: 808,
		Notes: "88 idle H-ticks vs proven M6 (808) / 220 vs SLVS-EC floor -> -9.8% RS (13.16ms)",
	},
	{
		ModeID: 8, Name: "M8 FX 8.3K 3:2 Open Gate 12-bit Alt",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 1380, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 808, VMAXLines: 2626, LinePeriodUs: 11.222, ReadoutMs: 15.49, NominalFPS: 33.9,
		MinSLVSECHTicks: 676, FastestKnown14bHTicks: 788, FastestKnown12bHTicks: 676,
		Notes: "Shares slot 4 / trow 4 with M6",
	},
	{
		ModeID: 9, Name: "M9 FX 8.3K 16:9 12-bit Alt",
		ActiveWidth: 8280, ActiveHeight: 4688, ActiveHLines: 1173, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 896, VMAXLines: 1252, LinePeriodUs: 12.444, ReadoutMs: 14.60, NominalFPS: 64.2,
		MinSLVSECHTicks: 676, FastestKnown14bHTicks: 808, FastestKnown12bHTicks: 808,
		Notes: "Shares slot 5 / trow 5 with M7",
	},
	{
		ModeID: 10, Name: "M10 FX 2x2 Bin 4.1K 3:2 12-bit (C120, 12L Split)",
		ActiveWidth: 4140, ActiveHeight: 2760, ActiveHLines: 690, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 606, VMAXLines: 814, LinePeriodUs: 8.417, ReadoutMs: 5.81, NominalFPS: 146.0,
		MinSLVSECHTicks: 338, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Near 586 ADC floor (~20 idle H-ticks = 3.3%); V-blank 124H (~1.04ms)",
	},
	{
		ModeID: 11, Name: "M11 FX 2x2 Bin 4K 16:9 12-bit (4K120, 12L Split)",
		ActiveWidth: 4140, ActiveHeight: 2344, ActiveHLines: 587, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 606, VMAXLines: 702, LinePeriodUs: 8.417, ReadoutMs: 4.94, NominalFPS: 169.2,
		MinSLVSECHTicks: 338, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Near 586 ADC floor (~20 idle H-ticks = 3.3%); V-blank 115H (~0.97ms)",
	},
	{
		ModeID: 12, Name: "M12 DX 5.4K 3:2 12-bit (C60, 12L Split)",
		ActiveWidth: 5904, ActiveHeight: 3636, ActiveHLines: 909, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 896, VMAXLines: 988, LinePeriodUs: 12.444, ReadoutMs: 11.31, NominalFPS: 81.3,
		MinSLVSECHTicks: 484, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "310 idle H-ticks/line (34.6%!) vs 586 ADC floor -> -34.6% RS (7.40ms, >120fps ceiling!)",
	},
	{
		ModeID: 13, Name: "M13 DX 5.4K 16:9 12-bit (5.4K60, 12L Split)",
		ActiveWidth: 5904, ActiveHeight: 3072, ActiveHLines: 769, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 896, VMAXLines: 848, LinePeriodUs: 12.444, ReadoutMs: 9.57, NominalFPS: 94.8,
		MinSLVSECHTicks: 484, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "310 idle H-ticks/line (34.6%!) vs 586 floor (SZ+0xe3596 stores 702, paced by op07/TG for 60p)",
	},
	{
		ModeID: 14, Name: "M14 FX 2x2 Bin 4.1K 3:2 12-bit Alt",
		ActiveWidth: 4140, ActiveHeight: 2760, ActiveHLines: 690, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 606, VMAXLines: 814, LinePeriodUs: 8.417, ReadoutMs: 5.81, NominalFPS: 146.0,
		MinSLVSECHTicks: 338, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Shares slot 6 / trow 6 with M10",
	},
	{
		ModeID: 15, Name: "M15 FX 2x2 Bin 4K 16:9 12-bit Alt",
		ActiveWidth: 4140, ActiveHeight: 2344, ActiveHLines: 587, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 606, VMAXLines: 702, LinePeriodUs: 8.417, ReadoutMs: 4.94, NominalFPS: 169.2,
		MinSLVSECHTicks: 338, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Shares slot 7 / trow 7 with M11",
	},
	{
		ModeID: 16, Name: "M16 2.3x Crop 4K 12-bit (12L Split)",
		ActiveWidth: 4368, ActiveHeight: 2176, ActiveHLines: 545, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 896, VMAXLines: 628, LinePeriodUs: 12.444, ReadoutMs: 6.78, NominalFPS: 128.0,
		MinSLVSECHTicks: 361, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "310 idle H-ticks/line (34.6%!) vs 586 floor -> 4.43ms RS (>190fps ceiling!)",
	},
	{
		ModeID: 17, Name: "M17 FX 2x2 Bin 4K 16:9 12-bit Alt 2",
		ActiveWidth: 4140, ActiveHeight: 2344, ActiveHLines: 587, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 606, VMAXLines: 702, LinePeriodUs: 8.417, ReadoutMs: 4.94, NominalFPS: 169.2,
		MinSLVSECHTicks: 338, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Shares slot 7 / trow 7 with M11",
	},
	{
		ModeID: 18, Name: "M18 DX 5.4K 16:9 12-bit Alt",
		ActiveWidth: 5904, ActiveHeight: 3072, ActiveHLines: 769, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 896, VMAXLines: 848, LinePeriodUs: 12.444, ReadoutMs: 9.57, NominalFPS: 94.8,
		MinSLVSECHTicks: 484, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Shares slot 9 / trow 9 with M13",
	},
	{
		ModeID: 19, Name: "M19 2.8K High-Speed 12-bit (12L Split)",
		ActiveWidth: 2760, ActiveHeight: 1840, ActiveHLines: 460, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 572, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 214.8,
		MinSLVSECHTicks: 226, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Already at 586 ADC floor (3.744ms = 1/267s RS, 214.8fps)",
	},
	{
		ModeID: 20, Name: "M20 FX Full 12-bit Single-Stream (12L Split)",
		ActiveWidth: 8280, ActiveHeight: 5520, ActiveHLines: 460, RowsPerH: 12, BitDepth: 12, DualStream: false,
		SLVSECLanes: 12, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 2756, LinePeriodUs: 8.139, ReadoutMs: 3.744, NominalFPS: 44.6,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "460H array scan (3.744ms) + 12b 12L drain (~13.0ms floor; up to ~60fps sensor ceiling)",
	},
	{
		ModeID: 21, Name: "M21 Cal / Flicker 12-bit (6L)",
		ActiveWidth: 2760, ActiveHeight: 152, ActiveHLines: 32, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 6, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 106, LinePeriodUs: 8.139, ReadoutMs: 0.260, NominalFPS: 1159.0,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "32H fast flicker/calibration strip",
	},
	{
		ModeID: 22, Name: "M22 Cal / Flicker 12-bit Alt (6L)",
		ActiveWidth: 2760, ActiveHeight: 152, ActiveHLines: 32, RowsPerH: 4, BitDepth: 12, DualStream: false,
		SLVSECLanes: 6, LaneRateGbps: 3.60, ClockHz: IMX609INCKHz,
		HMAXTicks: 586, VMAXLines: 106, LinePeriodUs: 8.139, ReadoutMs: 0.260, NominalFPS: 1159.0,
		MinSLVSECHTicks: 586, FastestKnown14bHTicks: 586, FastestKnown12bHTicks: 586,
		Notes: "Shares trow 13 with M21",
	},
}

// LookupIMX609Mode returns the verified IMX609ModeSpec for modeID, or nil if unknown.
func LookupIMX609Mode(modeID uint32) *IMX609ModeSpec {
	for i := range IMX609ModeTable {
		if IMX609ModeTable[i].ModeID == modeID {
			cp := IMX609ModeTable[i]
			return &cp
		}
	}
	return nil
}

// IsDoNotTouchIMX609Reg enforces the binary-verified RE B.3 + Task 2 IMX609
// register blacklist to prevent wedging PLL lock, power rails, standby, static
// analog timing LUTs, or SLVS-EC PHY desks during probes.
func IsDoNotTouchIMX609Reg(reg uint16) (bool, string) {
	switch reg {
	case 0x0000:
		return true, "0x0000 STANDBY/SW_RESET (wedges sensor streaming)"
	case 0x0001:
		return true, "0x0001 MODE_ID (desyncs SLVS-EC geometry vs SC2007 SDES)"
	case 0x0002, 0x0003:
		return true, fmt.Sprintf("0x%04x master mode/PLL control (hard-blacklisted)", reg)
	case 0x0018:
		return true, "0x0018 SLVS_LANES (breaks SLVS-EC lane configuration)"
	case 0x0032:
		return true, "0x0032 PARAM_HOLD (must never be left asserted)"
	case 0x0041:
		return true, "0x0041 STREAM_GATE (must never be left cleared)"
	case 0x0057:
		return true, "0x0057 wedges sensor streaming / abnormal state on real Z 8 silicon (requires reboot)"
	case 0x008E:
		return true, "0x008e latches abnormal color banding + SLVS-EC Link 1 error (requires reboot)"
	case 0x00D0, 0x00D1:
		return true, fmt.Sprintf("0x%04x clock/power gate", reg)
	case 0x0159, 0x015D, 0x015F, 0x0165:
		return true, fmt.Sprintf("0x%04x SLVS-EC Link TX enable / PHY trim", reg)
	case 0x0DBA:
		return true, "0x0dba PHY/analog power bringup control"
	case 0x3E0B, 0x3E0C, 0x3E19:
		// Verified Nikon dynamic op09 high-ISO trim (0x3e0b..0x3e0c) and still/video toggle (0x3e19).
		return false, ""
	}
	switch {
	case reg >= 0x0090 && reg <= 0x0098:
		return true, fmt.Sprintf("0x%04x in 0x0090..0x0098 block (wedges sensor / abnormal readout on real Z 8 silicon; requires reboot)", reg)
	case reg >= 0x0A00 && reg <= 0x0AFF:
		return true, fmt.Sprintf("0x%04x in SLVS-EC PHY EQ/PLL/deskew block [0x0A00..0x0AFF]", reg)
	case reg >= 0x0B40 && reg <= 0x0BAA:
		return true, fmt.Sprintf("0x%04x in static power-on analog timing LUT [0x0B40..0x0BAA] (never blind-sweep)", reg)
	case reg >= 0x2000 && reg <= 0x2FFF:
		return true, fmt.Sprintf("0x%04x in PLL/power/analog LDO block [0x2000..0x2FFF]", reg)
	case reg >= 0x3000 && reg <= 0x9FFF:
		return true, fmt.Sprintf("0x%04x in factory analog/bias/ramp/OTP block [0x3000..0x9FFF]", reg)
	}
	return false, ""
}

// IsSPI8Blacklisted reports whether IMX609 SPI8 register reg is hard-blacklisted.
func IsSPI8Blacklisted(reg uint16) bool {
	bad, _ := IsDoNotTouchIMX609Reg(reg)
	return bad
}

// ValidateDGOCandidates checks that every candidate avoids the DO-NOT-TOUCH blacklist.
func ValidateDGOCandidates(cands []DGOCandidate) error {
	for _, c := range cands {
		if bad, why := IsDoNotTouchIMX609Reg(c.Reg); bad {
			return fmt.Errorf("refusing DO-NOT-TOUCH IMX609 register %s: %s", c.RegHex, why)
		}
	}
	return nil
}

// BuiltinDGOCandidateProfile returns curated real-silicon Single-Stream DGO probe
// candidates derived from RE B.2 ("safe" = P0+P1+P3, "broad" = P0..P6, zero blacklisted regs).
func BuiltinDGOCandidateProfile(profile string) ([]DGOCandidate, error) {
	mk := func(reg uint16, vals []uint8, mask uint8, rationale string) []DGOCandidate {
		out := make([]DGOCandidate, 0, len(vals))
		for _, v := range vals {
			name, _ := DescribeIMX609Reg(reg, v)
			out = append(out, DGOCandidate{
				Reg:       reg,
				RegHex:    fmt.Sprintf("0x%04x", reg),
				Val:       v,
				ValHex:    fmt.Sprintf("0x%02x", v),
				Mask:      mask,
				MaskHex:   fmt.Sprintf("0x%02x", mask),
				Name:      name,
				Rationale: rationale,
			})
		}
		return out
	}

	var cands []DGOCandidate
	// P0: 0x0084 FDG_SEL upper bits b2..b7 (alone and paired with PriHCG b0).
	cands = append(cands, mk(0x0084, []uint8{0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x05, 0x09, 0x0C, 0x0F}, 0xff,
		"P0: FDG_SEL upper bits b2..b7 (auto-FDG / in-sensor DCG combine candidate)")...)
	// P1: 0x0085 & 0x0086 immediately adjacent to FDG_SEL.
	cands = append(cands, mk(0x0085, []uint8{0x00, 0x01, 0x02, 0x07, 0x0f}, 0xff,
		"P1: FDG companion mask adjacent to 0x0084 (op0 baseline=0x03)")...)
	cands = append(cands, mk(0x0086, []uint8{0x01, 0x02, 0x03, 0x04, 0x08}, 0xff,
		"P1: FDG companion mode adjacent to 0x0084 (op0 baseline=0x00)")...)

	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "safe", "":
		return cands, nil
	case "broad":
		// P2: untouched 0x0080..0x0083 & 0x0087..0x0088 FDG block neighbors.
		cands = append(cands, mk(0x0080, []uint8{0x01, 0x02}, 0xff, "P2: untouched 0x0080..0x008f FDG/DCG block")...)
		cands = append(cands, mk(0x0081, []uint8{0x01, 0x02}, 0xff, "P2: untouched 0x0080..0x008f FDG/DCG block")...)
		cands = append(cands, mk(0x0082, []uint8{0x01, 0x02}, 0xff, "P2: untouched 0x0080..0x008f FDG/DCG block")...)
		cands = append(cands, mk(0x0083, []uint8{0x01, 0x02}, 0xff, "P2: untouched 0x0080..0x008f FDG/DCG block")...)
		cands = append(cands, mk(0x0087, []uint8{0x01, 0x02}, 0xff, "P2: untouched 0x0080..0x008f FDG/DCG block")...)
		cands = append(cands, mk(0x0088, []uint8{0x01, 0x02}, 0xff, "P2: untouched 0x0080..0x008f FDG/DCG block")...)
		// P4: 0x006A PGA routing control.
		cands = append(cands, mk(0x006A, []uint8{0x01, 0x02, 0x03}, 0x03, "P4: PGA dual-channel routing control")...)
		// P5: single-bit output mux tests (0x0012, 0x0043; 0x0002 excluded per hard blacklist 0x0000..0x0003).
		cands = append(cands, mk(0x0012, []uint8{0x40}, 0x40, "P5: OUT_CFG0 bit6 toggle (14b vs 12b flag)")...)
		cands = append(cands, mk(0x0043, []uint8{0x01}, 0x01, "P5: DUAL_STREAM mux enable probe")...)
		// P6: 0x004A..0x004B multi-exposure / DOL candidates.
		cands = append(cands, mk(0x004A, []uint8{0x01, 0x02}, 0xff, "P6: multi-exposure / DOL shutter option 0")...)
		cands = append(cands, mk(0x004B, []uint8{0x01, 0x02}, 0xff, "P6: multi-exposure / DOL shutter option 1")...)
		return cands, nil
	default:
		return nil, fmt.Errorf("unknown dgo-single-scan profile %q (want safe|broad|custom)", profile)
	}
}

// ComputeTimingBudget combines live measured timings and register values with a
// reference IMX609ModeSpec to quantify idle H-ticks, idle V-blank, and speedup headroom.
func ComputeTimingBudget(spec *IMX609ModeSpec, liveHMAX, liveVMAX uint32, vdPeriodUs, sofToEofUs, vblankUs float64) *TimingBudgetAnalysis {
	out := &TimingBudgetAnalysis{
		MeasuredVDPeriodUs: vdPeriodUs,
		MeasuredSOFToEOFUs: sofToEofUs,
		MeasuredVBlankUs:   vblankUs,
	}

	var activeLines uint32
	if spec != nil {
		out.ModeID = spec.ModeID
		out.ModeName = spec.Name
		out.BitDepth = spec.BitDepth
		out.DualStream = spec.DualStream
		out.ClockHz = spec.ClockHz
		out.SLVSECMinHTicks = spec.MinSLVSECHTicks
		if spec.BitDepth == 12 && spec.FastestKnown12bHTicks > 0 {
			out.FastestRefHTicks = spec.FastestKnown12bHTicks
		} else {
			out.FastestRefHTicks = spec.FastestKnown14bHTicks
		}
		activeLines = spec.ActiveHLines + spec.OBAndDummyHLines
		if activeLines == 0 {
			activeLines = spec.ActiveHeight
		}
		out.ActivePlusOBLines = activeLines
		if liveHMAX == 0 {
			liveHMAX = spec.HMAXTicks
		}
		if liveVMAX == 0 {
			liveVMAX = spec.VMAXLines
		}
	} else {
		out.ModeName = "UNKNOWN_MODE"
	}

	out.LinePeriodTicks = liveHMAX
	out.TotalVLines = liveVMAX

	if out.ClockHz > 0 && liveHMAX > 0 {
		out.LinePeriodUs = float64(liveHMAX) * 1e6 / float64(out.ClockHz)
	} else if spec != nil && spec.LinePeriodUs > 0 {
		out.LinePeriodUs = spec.LinePeriodUs
	} else if vdPeriodUs > 0 && liveVMAX > 0 {
		out.LinePeriodUs = vdPeriodUs / float64(liveVMAX)
	}

	if sofToEofUs > 0 {
		out.ActiveReadoutMs = sofToEofUs / 1000.0
	} else if out.LinePeriodUs > 0 && activeLines > 0 {
		out.ActiveReadoutMs = (out.LinePeriodUs * float64(activeLines)) / 1000.0
	} else if spec != nil && spec.ReadoutMs > 0 {
		out.ActiveReadoutMs = spec.ReadoutMs
	}
	if out.ActiveReadoutMs > 0 {
		out.ActiveReadoutInvSec = 1000.0 / out.ActiveReadoutMs
	}

	if vdPeriodUs > 0 {
		out.FramePeriodMs = vdPeriodUs / 1000.0
	} else if out.LinePeriodUs > 0 && liveVMAX > 0 {
		out.FramePeriodMs = (out.LinePeriodUs * float64(liveVMAX)) / 1000.0
	} else if spec != nil && spec.NominalFPS > 0 {
		out.FramePeriodMs = 1000.0 / spec.NominalFPS
	}
	if out.FramePeriodMs > 0 {
		out.MeasuredFPS = 1000.0 / out.FramePeriodMs
	}

	// Idle H-ticks ("空 H-ticks") vs SLVS-EC serialization floor and fastest mode ref.
	if liveHMAX > 0 && out.SLVSECMinHTicks > 0 {
		out.IdleHTicksVsSLVSEC = int32(liveHMAX) - int32(out.SLVSECMinHTicks)
		out.IdleHPctVsSLVSEC = 100.0 * float64(out.IdleHTicksVsSLVSEC) / float64(liveHMAX)
	}
	if liveHMAX > 0 && out.FastestRefHTicks > 0 {
		out.IdleHTicksVsFastest = int32(liveHMAX) - int32(out.FastestRefHTicks)
		out.IdleHPctVsFastest = 100.0 * float64(out.IdleHTicksVsFastest) / float64(liveHMAX)
	}

	// Idle V-blank lines & ms ("空 V-ticks").
	if liveVMAX > 0 && activeLines > 0 {
		out.IdleVBlankLines = int32(liveVMAX) - int32(activeLines)
		out.IdleVBlankPct = 100.0 * float64(out.IdleVBlankLines) / float64(liveVMAX)
		if out.LinePeriodUs > 0 && out.IdleVBlankLines > 0 {
			out.IdleVBlankMs = (float64(out.IdleVBlankLines) * out.LinePeriodUs) / 1000.0
		}
	}
	if out.IdleVBlankMs == 0 && vblankUs > 0 {
		out.IdleVBlankMs = vblankUs / 1000.0
		if vdPeriodUs > 0 {
			out.IdleVBlankPct = 100.0 * vblankUs / vdPeriodUs
		}
	}

	// Estimate safe readout speedup bound (bounded by the stricter of SLVS-EC floor
	// and fastest observed reference H-period in the same ADC bit depth).
	bestFloor := out.SLVSECMinHTicks
	if out.FastestRefHTicks > bestFloor {
		bestFloor = out.FastestRefHTicks
	}
	if liveHMAX > 0 && bestFloor > 0 && liveHMAX > bestFloor {
		out.EstMaxReadoutSpeedupPct = 100.0 * float64(liveHMAX-bestFloor) / float64(liveHMAX)
		if out.ActiveReadoutMs > 0 {
			out.EstMinReadoutMs = out.ActiveReadoutMs * (float64(bestFloor) / float64(liveHMAX))
		}
	} else {
		out.EstMinReadoutMs = out.ActiveReadoutMs
	}

	// Estimate theoretical FPS ceiling if V-blank is trimmed to a 4% safety floor.
	minFrameMs := out.EstMinReadoutMs * 1.04
	if minFrameMs > 0 {
		out.EstMaxFPSHeadroom = 1000.0 / minFrameMs
	}

	switch {
	case out.EstMaxReadoutSpeedupPct <= 1.0 && out.IdleVBlankPct > 25.0:
		out.BottleneckNote = "Line H-period is already near physical ADC/SLVS-EC floor; primary headroom is V-blank (FPS), not rolling-shutter scan time"
	case out.EstMaxReadoutSpeedupPct > 1.0:
		out.BottleneckNote = fmt.Sprintf("H-line contains ~%.1f%% trimmable idle ticks vs fastest ref (%d vs %d ticks); verify empirically with timing-probe",
			out.EstMaxReadoutSpeedupPct, liveHMAX, bestFloor)
	default:
		out.BottleneckNote = "Near physical ADC/SLVS-EC floor on both H-line and V-blank"
	}
	return out
}

// ============================================================================
// Frozen Wire ABI Codecs for CMD 14..17 (firmware/nknmod/nknprobe_abi.h)
// ============================================================================

const (
	// CMD_TIMING_MEASURE (15) -> nknprobe_timing_report_t (0x628 = 1576 B)
	NKNProbeTimingMagic      uint32 = 0x474D5443 // "CTMG" LE
	NKNProbeTimingVersion    uint32 = 1
	NKNProbeTimingSize       uint32 = 0x628 // 1576 B
	NKNProbeTimingMaxSamples uint32 = 32
	NKNProbeTimingMaxTGRegs  uint32 = 32
	NKNProbeTimingMaxErrRegs uint32 = 32
	NKNProbeTimingMaxIMXRegs uint32 = 48

	NKNPrbTimingFVDRAMLive  uint32 = 1 << 0
	NKNPrbTimingFVDSPILive  uint32 = 1 << 1
	NKNPrbTimingFVDHist     uint32 = 1 << 2
	NKNPrbTimingFSOFLive    uint32 = 1 << 3
	NKNPrbTimingFTimeout    uint32 = 1 << 4
	NKNPrbTimingFShutdown   uint32 = 1 << 5
	NKNPrbTimingFDualStream uint32 = 1 << 6

	// CMD_DGO_STATE (16) -> nknprobe_dgo_state_t (0x4B0 = 1200 B)
	NKNProbeDgoMagic         uint32 = 0x4F474443 // "CDGO" LE
	NKNProbeDgoVersion       uint32 = 1
	NKNProbeDgoSize          uint32 = 0x4B0 // 1200 B
	NKNProbeDgoPage0Len      uint32 = 256
	NKNProbeDgoMaxExtraRegs  uint32 = 32
	NKNProbeDgoMaxSC2007Regs uint32 = 40

	// CMD_TIMING_APPLY_TTL (17) -> nknprobe_timing_apply_{req,resp}_t (0xA0 = 160 B)
	NKNProbeTApplyMagic       uint32 = 0x594C5054 // "TPLY" LE
	NKNProbeTApplyVersion     uint32 = 1
	NKNProbeTApplySize        uint32 = 0xA0 // 160 B
	NKNProbeTApplyMaxMMIOOvr  uint32 = 4
	NKNProbeTApplyMaxSpi8Ovr  uint32 = 8
	NKNProbeTApplyDefaultTTL  uint32 = 8
	NKNProbeTApplyMaxTTL      uint32 = 60
	NKNProbeTApplyMaxFallbkMs uint32 = 15000

	// Special restore targets for CMD_SPI8_RESTORE.
	NKNProbeRestoreAll  uint32 = 0xFFFFFFFF
	NKNProbeRestoreMMIO uint32 = 0xFFFFFFFE
)

// IMX609RegRead decodes one 4-byte nknprobe_imx_reg_t entry.
type IMX609RegRead struct {
	Reg    uint16 `json:"reg"`
	RegHex string `json:"reg_hex"`
	Name   string `json:"name"`
	Val    uint8  `json:"val"`
	ValHex string `json:"val_hex"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

func decodeIMXRegSlice(raw []byte, count uint32, maxCount uint32) []IMX609RegRead {
	if count > maxCount {
		count = maxCount
	}
	out := make([]IMX609RegRead, 0, count)
	le := binary.LittleEndian
	for i := uint32(0); i < count; i++ {
		off := int(i) * 4
		reg := le.Uint16(raw[off : off+2])
		val := raw[off+2]
		ok := raw[off+3] != 0
		name, detail := DescribeIMX609Reg(reg, val)
		out = append(out, IMX609RegRead{
			Reg:    reg,
			RegHex: fmt.Sprintf("0x%04x", reg),
			Name:   name,
			Val:    val,
			ValHex: fmt.Sprintf("0x%02x", val),
			OK:     ok,
			Detail: detail,
		})
	}
	return out
}

func decodeRegSnapSlice(raw []byte, count uint32, maxCount uint32) []CMOSSnapReg {
	if count > maxCount {
		count = maxCount
	}
	out := make([]CMOSSnapReg, 0, count)
	le := binary.LittleEndian
	for i := uint32(0); i < count; i++ {
		off := int(i) * 16
		addr := le.Uint64(raw[off : off+8])
		val := le.Uint32(raw[off+8 : off+12])
		esr := le.Uint32(raw[off+12 : off+16])
		r := CMOSSnapReg{
			Addr:    addr,
			AddrHex: fmt.Sprintf("0x%08x", addr),
			Val:     val,
			ValHex:  fmt.Sprintf("0x%08x", val),
			ESR:     esr,
			Faulted: esr != 0,
		}
		if esr != 0 {
			r.ESRDesc = DescribeEL1ESR(uint64(esr))
		}
		out = append(out, r)
	}
	return out
}

// TimingReport decodes nknprobe_timing_report_t (0x628 = 1576 B) from CMD_TIMING_MEASURE (15).
type TimingReport struct {
	CapturedAt       string          `json:"captured_at"`
	Magic            uint32          `json:"magic"`
	Version          uint32          `json:"version"`
	CntFrqHz         uint32          `json:"cntfrq_hz"`
	SamplesCollected uint32          `json:"samples_collected"`
	SOFSamples       uint32          `json:"sof_samples"`
	ElapsedUs        uint32          `json:"elapsed_us"`
	VDSeqStart       uint32          `json:"vd_seq_start"`
	VDSeqEnd         uint32          `json:"vd_seq_end"`
	VDPeriodMinUs    uint32          `json:"vd_period_min_us"`
	VDPeriodAvgUs    uint32          `json:"vd_period_avg_us"`
	VDPeriodMedUs    uint32          `json:"vd_period_med_us,omitempty"`
	VDPeriodMaxUs    uint32          `json:"vd_period_max_us"`
	SOFToEOFMinUs    uint32          `json:"sof_to_eof_min_us"`
	SOFToEOFAvgUs    uint32          `json:"sof_to_eof_avg_us"`
	SOFToEOFMaxUs    uint32          `json:"sof_to_eof_max_us"`
	VBlankAvgUs      uint32          `json:"vblank_avg_us"`
	Flags            uint32          `json:"flags"`
	FlagNames        []string        `json:"flag_names,omitempty"`
	DualStream       bool            `json:"dual_stream"`
	RAMVDStart       uint64          `json:"ram_vd_start"`
	RAMVDEnd         uint64          `json:"ram_vd_end"`
	RAMVDPhase       uint32          `json:"ram_vd_phase"`
	CtxMode          uint32          `json:"ctx_mode"`
	CtxHMAX          uint16          `json:"ctx_hmax"`
	CtxVMAX          uint16          `json:"ctx_vmax"`
	TGRegs           []CMOSSnapReg   `json:"tg_regs"`
	LinkErrRegs      []CMOSSnapReg   `json:"link_err_regs"`
	IMXTimingRegs    []IMX609RegRead `json:"imx_timing_regs"`
	VDPeriodsUs      []uint32        `json:"vd_periods_us,omitempty"`
	SOFToEOFUs       []uint32        `json:"sof_to_eof_us,omitempty"`
}

// FormatTimingFlags returns human-readable flag names for nknprobe_timing_report_t.flags.
func FormatTimingFlags(f uint32) []string {
	var out []string
	if f&NKNPrbTimingFVDRAMLive != 0 {
		out = append(out, "VD_RAM_LIVE")
	}
	if f&NKNPrbTimingFVDSPILive != 0 {
		out = append(out, "VD_SPI_LIVE")
	}
	if f&NKNPrbTimingFVDHist != 0 {
		out = append(out, "VD_HIST")
	}
	if f&NKNPrbTimingFSOFLive != 0 {
		out = append(out, "SOF_LIVE")
	}
	if f&NKNPrbTimingFTimeout != 0 {
		out = append(out, "TIMEOUT")
	}
	if f&NKNPrbTimingFShutdown != 0 {
		out = append(out, "SHUTDOWN")
	}
	if f&NKNPrbTimingFDualStream != 0 {
		out = append(out, "DUAL_STREAM")
	}
	return out
}

// EncodeTimingReport serializes a TimingReport to exact 0x628-byte LE wire format (for tests/tooling).
func EncodeTimingReport(r *TimingReport) []byte {
	buf := make([]byte, NKNProbeTimingSize)
	le := binary.LittleEndian
	magic := r.Magic
	if magic == 0 {
		magic = NKNProbeTimingMagic
	}
	ver := r.Version
	if ver == 0 {
		ver = NKNProbeTimingVersion
	}
	le.PutUint32(buf[0x000:], magic)
	le.PutUint32(buf[0x004:], ver)
	le.PutUint32(buf[0x008:], r.CntFrqHz)
	le.PutUint32(buf[0x00C:], r.SamplesCollected)
	le.PutUint32(buf[0x010:], r.SOFSamples)
	le.PutUint32(buf[0x014:], r.ElapsedUs)
	le.PutUint32(buf[0x018:], r.VDSeqStart)
	le.PutUint32(buf[0x01C:], r.VDSeqEnd)
	le.PutUint32(buf[0x020:], r.VDPeriodMinUs)
	le.PutUint32(buf[0x024:], r.VDPeriodAvgUs)
	le.PutUint32(buf[0x028:], r.VDPeriodMaxUs)
	le.PutUint32(buf[0x02C:], r.SOFToEOFMinUs)
	le.PutUint32(buf[0x030:], r.SOFToEOFAvgUs)
	le.PutUint32(buf[0x034:], r.SOFToEOFMaxUs)
	le.PutUint32(buf[0x038:], r.VBlankAvgUs)
	le.PutUint32(buf[0x03C:], r.Flags)
	le.PutUint64(buf[0x040:], r.RAMVDStart)
	le.PutUint64(buf[0x048:], r.RAMVDEnd)
	le.PutUint32(buf[0x050:], r.CtxMode)
	le.PutUint16(buf[0x054:], r.CtxHMAX)
	le.PutUint16(buf[0x056:], r.CtxVMAX)
	tgN := uint32(len(r.TGRegs))
	if tgN > NKNProbeTimingMaxTGRegs {
		tgN = NKNProbeTimingMaxTGRegs
	}
	le.PutUint32(buf[0x058:], tgN)
	errN := uint32(len(r.LinkErrRegs))
	if errN > NKNProbeTimingMaxErrRegs {
		errN = NKNProbeTimingMaxErrRegs
	}
	le.PutUint32(buf[0x05C:], errN)
	imxN := uint32(len(r.IMXTimingRegs))
	if imxN > NKNProbeTimingMaxIMXRegs {
		imxN = NKNProbeTimingMaxIMXRegs
	}
	le.PutUint32(buf[0x060:], imxN)
	le.PutUint32(buf[0x064:], r.RAMVDPhase)

	for i := uint32(0); i < tgN; i++ {
		off := 0x068 + int(i)*16
		le.PutUint64(buf[off:], r.TGRegs[i].Addr)
		le.PutUint32(buf[off+8:], r.TGRegs[i].Val)
		le.PutUint32(buf[off+12:], r.TGRegs[i].ESR)
	}
	for i := uint32(0); i < errN; i++ {
		off := 0x268 + int(i)*16
		le.PutUint64(buf[off:], r.LinkErrRegs[i].Addr)
		le.PutUint32(buf[off+8:], r.LinkErrRegs[i].Val)
		le.PutUint32(buf[off+12:], r.LinkErrRegs[i].ESR)
	}
	for i := uint32(0); i < imxN; i++ {
		off := 0x468 + int(i)*4
		le.PutUint16(buf[off:], r.IMXTimingRegs[i].Reg)
		buf[off+2] = r.IMXTimingRegs[i].Val
		if r.IMXTimingRegs[i].OK {
			buf[off+3] = 1
		}
	}
	for i := 0; i < len(r.VDPeriodsUs) && i < int(NKNProbeTimingMaxSamples); i++ {
		le.PutUint32(buf[0x528+i*4:], r.VDPeriodsUs[i])
	}
	for i := 0; i < len(r.SOFToEOFUs) && i < int(NKNProbeTimingMaxSamples); i++ {
		le.PutUint32(buf[0x5A8+i*4:], r.SOFToEOFUs[i])
	}
	return buf
}

// DecodeTimingReport parses a 0x628-byte nknprobe_timing_report_t ("CTMG") payload.
func DecodeTimingReport(raw []byte) (*TimingReport, error) {
	if len(raw) < int(NKNProbeTimingSize) {
		return nil, fmt.Errorf("timing report too short: %dB < %dB", len(raw), NKNProbeTimingSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x000:0x004])
	if magic != NKNProbeTimingMagic {
		return nil, fmt.Errorf("timing report bad magic 0x%08x (want 0x%08x \"CTMG\")", magic, NKNProbeTimingMagic)
	}
	ver := le.Uint32(raw[0x004:0x008])
	samples := le.Uint32(raw[0x00C:0x010])
	if samples > NKNProbeTimingMaxSamples {
		samples = NKNProbeTimingMaxSamples
	}
	sofSamples := le.Uint32(raw[0x010:0x014])
	if sofSamples > NKNProbeTimingMaxSamples {
		sofSamples = NKNProbeTimingMaxSamples
	}
	flags := le.Uint32(raw[0x03C:0x040])
	tgCnt := le.Uint32(raw[0x058:0x05C])
	errCnt := le.Uint32(raw[0x05C:0x060])
	imxCnt := le.Uint32(raw[0x060:0x064])

	vdArr := make([]uint32, samples)
	for i := uint32(0); i < samples; i++ {
		vdArr[i] = le.Uint32(raw[0x528+int(i)*4 : 0x52C+int(i)*4])
	}
	var vdMed uint32
	if len(vdArr) > 0 {
		sorted := append([]uint32(nil), vdArr...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		mid := len(sorted) / 2
		if len(sorted)%2 == 1 {
			vdMed = sorted[mid]
		} else {
			vdMed = uint32((uint64(sorted[mid-1]) + uint64(sorted[mid])) / 2)
		}
	}
	sofArr := make([]uint32, sofSamples)
	for i := uint32(0); i < sofSamples; i++ {
		sofArr[i] = le.Uint32(raw[0x5A8+int(i)*4 : 0x5AC+int(i)*4])
	}

	return &TimingReport{
		CapturedAt:       time.Now().UTC().Format(time.RFC3339),
		Magic:            magic,
		Version:          ver,
		CntFrqHz:         le.Uint32(raw[0x008:0x00C]),
		SamplesCollected: samples,
		SOFSamples:       sofSamples,
		ElapsedUs:        le.Uint32(raw[0x014:0x018]),
		VDSeqStart:       le.Uint32(raw[0x018:0x01C]),
		VDSeqEnd:         le.Uint32(raw[0x01C:0x020]),
		VDPeriodMinUs:    le.Uint32(raw[0x020:0x024]),
		VDPeriodAvgUs:    le.Uint32(raw[0x024:0x028]),
		VDPeriodMedUs:    vdMed,
		VDPeriodMaxUs:    le.Uint32(raw[0x028:0x02C]),
		SOFToEOFMinUs:    le.Uint32(raw[0x02C:0x030]),
		SOFToEOFAvgUs:    le.Uint32(raw[0x030:0x034]),
		SOFToEOFMaxUs:    le.Uint32(raw[0x034:0x038]),
		VBlankAvgUs:      le.Uint32(raw[0x038:0x03C]),
		Flags:            flags,
		FlagNames:        FormatTimingFlags(flags),
		DualStream:       flags&NKNPrbTimingFDualStream != 0,
		RAMVDStart:       le.Uint64(raw[0x040:0x048]),
		RAMVDEnd:         le.Uint64(raw[0x048:0x050]),
		CtxMode:          le.Uint32(raw[0x050:0x054]),
		CtxHMAX:          le.Uint16(raw[0x054:0x056]),
		CtxVMAX:          le.Uint16(raw[0x056:0x058]),
		RAMVDPhase:       le.Uint32(raw[0x064:0x068]),
		TGRegs:           decodeRegSnapSlice(raw[0x068:], tgCnt, NKNProbeTimingMaxTGRegs),
		LinkErrRegs:      decodeRegSnapSlice(raw[0x268:], errCnt, NKNProbeTimingMaxErrRegs),
		IMXTimingRegs:    decodeIMXRegSlice(raw[0x468:], imxCnt, NKNProbeTimingMaxIMXRegs),
		VDPeriodsUs:      vdArr,
		SOFToEOFUs:       sofArr,
	}, nil
}

// DGOStreamCtx decodes the compact 56-byte CTX or SH exposure/timing block in CDGO.
type DGOStreamCtx struct {
	ModeID      uint32       `json:"mode_id"`
	HMAX        uint16       `json:"hmax"`
	VMAX        uint16       `json:"vmax"`
	PriSv       RationalPair `json:"pri_sv"`
	PriTv       RationalPair `json:"pri_tv"`
	SecSv       RationalPair `json:"sec_sv"`
	SecTv       RationalPair `json:"sec_tv"`
	PPC         [4]uint32    `json:"ppc_q12"`
	PPCUnity    bool         `json:"ppc_unity"`
}

func encodeDGOStreamCtx(dst []byte, c DGOStreamCtx) {
	le := binary.LittleEndian
	le.PutUint32(dst[0x00:], c.ModeID)
	le.PutUint16(dst[0x04:], c.HMAX)
	le.PutUint16(dst[0x06:], c.VMAX)
	le.PutUint32(dst[0x08:], c.PriSv.Scale)
	le.PutUint32(dst[0x0C:], c.PriSv.Val)
	le.PutUint32(dst[0x10:], c.PriTv.Scale)
	le.PutUint32(dst[0x14:], c.PriTv.Val)
	le.PutUint32(dst[0x18:], c.SecSv.Scale)
	le.PutUint32(dst[0x1C:], c.SecSv.Val)
	le.PutUint32(dst[0x20:], c.SecTv.Scale)
	le.PutUint32(dst[0x24:], c.SecTv.Val)
	for i := 0; i < 4; i++ {
		le.PutUint32(dst[0x28+i*4:], c.PPC[i])
	}
}

func decodeDGOStreamCtx(raw []byte) DGOStreamCtx {
	le := binary.LittleEndian
	c := DGOStreamCtx{
		ModeID: le.Uint32(raw[0x00:0x04]),
		HMAX:   le.Uint16(raw[0x04:0x06]),
		VMAX:   le.Uint16(raw[0x06:0x08]),
		PriSv:  RationalPair{Scale: le.Uint32(raw[0x08:0x0C]), Val: le.Uint32(raw[0x0C:0x10])},
		PriTv:  RationalPair{Scale: le.Uint32(raw[0x10:0x14]), Val: le.Uint32(raw[0x14:0x18])},
		SecSv:  RationalPair{Scale: le.Uint32(raw[0x18:0x1C]), Val: le.Uint32(raw[0x1C:0x20])},
		SecTv:  RationalPair{Scale: le.Uint32(raw[0x20:0x24]), Val: le.Uint32(raw[0x24:0x28])},
	}
	for i := 0; i < 4; i++ {
		c.PPC[i] = le.Uint32(raw[0x28+i*4 : 0x2C+i*4])
	}
	c.PPCUnity = IsPPCUnity(c.PPC)
	return c
}

// DGOStateReport decodes nknprobe_dgo_state_t (0x4B0 = 1200 B) from CMD_DGO_STATE (16).
type DGOStateReport struct {
	CapturedAt          string          `json:"captured_at"`
	Magic               uint32          `json:"magic"`
	Version             uint32          `json:"version"`
	VDSeq               uint32          `json:"vd_seq"`
	TSUs                uint32          `json:"ts_us"`
	Reg0084Stage        uint8           `json:"reg0084_stage"`
	Reg0084StageDesc    string          `json:"reg0084_stage_desc"`
	Reg0084Live         uint8           `json:"reg0084_live"`
	Reg0084LiveDesc     string          `json:"reg0084_live_desc"`
	Reg0084UpperBits    uint8           `json:"reg0084_upper_bits"`
	DualStreamFlag      bool            `json:"dual_stream_flag"`
	ReadoutTopology     string          `json:"readout_topology"`
	Spi8Hz              uint32          `json:"spi8_hz"`
	ActiveSpi8Overrides uint32          `json:"active_spi8_overrides"`
	ActiveMMIOOverrides uint32          `json:"active_mmio_overrides"`
	IMXPage0OK          bool            `json:"imx_page0_ok"`
	IMXPage0AllZero     bool            `json:"imx_page0_all_zero,omitempty"`
	SZInfoPtr           uint64          `json:"sz_info_ptr"`
	SZInfoPtrHex        string          `json:"sz_info_ptr_hex"`
	RAMVDCnt            uint64          `json:"ram_vd_cnt"`
	CTX                 DGOStreamCtx    `json:"ctx"`
	SH                  DGOStreamCtx    `json:"sh"`
	ModeSpec            *IMX609ModeSpec `json:"mode_spec,omitempty"`
	IMXPage0            []byte          `json:"-"`
	IMXPage0Hex         string          `json:"imx_page0_hex,omitempty"`
	IMXExtra            []IMX609RegRead `json:"imx_extra"`
	SC2007Regs          []CMOSSnapReg   `json:"sc2007_regs"`
	LinkErrTotal        uint64          `json:"link_err_total"`
}

// EncodeDGOStateReport serializes a DGOStateReport to exact 0x4B0-byte LE wire format.
func EncodeDGOStateReport(r *DGOStateReport) []byte {
	buf := make([]byte, NKNProbeDgoSize)
	le := binary.LittleEndian
	magic := r.Magic
	if magic == 0 {
		magic = NKNProbeDgoMagic
	}
	ver := r.Version
	if ver == 0 {
		ver = NKNProbeDgoVersion
	}
	le.PutUint32(buf[0x000:], magic)
	le.PutUint32(buf[0x004:], ver)
	le.PutUint32(buf[0x008:], r.VDSeq)
	le.PutUint32(buf[0x00C:], r.TSUs)
	le.PutUint32(buf[0x010:], uint32(r.Reg0084Stage))
	if r.DualStreamFlag {
		le.PutUint32(buf[0x014:], 1)
	}
	le.PutUint32(buf[0x018:], r.Spi8Hz)
	le.PutUint32(buf[0x01C:], r.ActiveSpi8Overrides)
	le.PutUint32(buf[0x020:], r.ActiveMMIOOverrides)
	if r.IMXPage0OK {
		le.PutUint32(buf[0x024:], 1)
	}
	exN := uint32(len(r.IMXExtra))
	if exN > NKNProbeDgoMaxExtraRegs {
		exN = NKNProbeDgoMaxExtraRegs
	}
	le.PutUint32(buf[0x028:], exN)
	scN := uint32(len(r.SC2007Regs))
	if scN > NKNProbeDgoMaxSC2007Regs {
		scN = NKNProbeDgoMaxSC2007Regs
	}
	le.PutUint32(buf[0x02C:], scN)
	le.PutUint64(buf[0x030:], r.SZInfoPtr)
	le.PutUint64(buf[0x038:], r.RAMVDCnt)
	encodeDGOStreamCtx(buf[0x040:0x078], r.CTX)
	encodeDGOStreamCtx(buf[0x078:0x0B0], r.SH)
	if len(r.IMXPage0) > 0 {
		n := len(r.IMXPage0)
		if n > int(NKNProbeDgoPage0Len) {
			n = int(NKNProbeDgoPage0Len)
		}
		copy(buf[0x0B0:0x0B0+n], r.IMXPage0[:n])
	}
	for i := uint32(0); i < exN; i++ {
		off := 0x1B0 + int(i)*4
		le.PutUint16(buf[off:], r.IMXExtra[i].Reg)
		buf[off+2] = r.IMXExtra[i].Val
		if r.IMXExtra[i].OK {
			buf[off+3] = 1
		}
	}
	for i := uint32(0); i < scN; i++ {
		off := 0x230 + int(i)*16
		le.PutUint64(buf[off:], r.SC2007Regs[i].Addr)
		le.PutUint32(buf[off+8:], r.SC2007Regs[i].Val)
		le.PutUint32(buf[off+12:], r.SC2007Regs[i].ESR)
	}
	return buf
}

// DecodeDGOStateReport parses a 0x4B0-byte nknprobe_dgo_state_t ("CDGO") payload.
func DecodeDGOStateReport(raw []byte) (*DGOStateReport, error) {
	if len(raw) < int(NKNProbeDgoSize) {
		return nil, fmt.Errorf("dgo state too short: %dB < %dB", len(raw), NKNProbeDgoSize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x000:0x004])
	if magic != NKNProbeDgoMagic {
		return nil, fmt.Errorf("dgo state bad magic 0x%08x (want 0x%08x \"CDGO\")", magic, NKNProbeDgoMagic)
	}
	ver := le.Uint32(raw[0x004:0x008])
	reg84Stage := uint8(le.Uint32(raw[0x010:0x014]) & 0xff)
	dualFlag := le.Uint32(raw[0x014:0x018]) != 0
	page0OK := le.Uint32(raw[0x024:0x028]) != 0
	exCnt := le.Uint32(raw[0x028:0x02C])
	scCnt := le.Uint32(raw[0x02C:0x030])
	szPtr := le.Uint64(raw[0x030:0x038])
	ctx := decodeDGOStreamCtx(raw[0x040:0x078])
	sh := decodeDGOStreamCtx(raw[0x078:0x0B0])
	page0 := append([]byte(nil), raw[0x0B0:0x0B0+NKNProbeDgoPage0Len]...)
	scRegs := decodeRegSnapSlice(raw[0x230:], scCnt, NKNProbeDgoMaxSC2007Regs)

	page0AllZero := true
	for _, bb := range page0 {
		if bb != 0 {
			page0AllZero = false
			break
		}
	}

	reg84Live := reg84Stage
	if page0OK && !page0AllZero {
		reg84Live = page0[0x84]
	}
	_, stageDesc := DescribeIMX609Reg(0x0084, reg84Stage)
	_, liveDesc := DescribeIMX609Reg(0x0084, reg84Live)

	topo := "SINGLE_STREAM (12-lane SLVS-EC split)"
	if dualFlag || (page0OK && !page0AllZero && page0[0x43]&1 != 0) {
		topo = "DUAL_STREAM (Mode 0: Link0 6L Sec LV + Link1 6L Pri Still)"
	}

	errMap := ExtractSLVSECErrorMap(scRegs)
	var errTot uint64
	for _, v := range errMap {
		errTot += uint64(v)
	}

	return &DGOStateReport{
		CapturedAt:          time.Now().UTC().Format(time.RFC3339),
		Magic:               magic,
		Version:             ver,
		VDSeq:               le.Uint32(raw[0x008:0x00C]),
		TSUs:                le.Uint32(raw[0x00C:0x010]),
		Reg0084Stage:        reg84Stage,
		Reg0084StageDesc:    stageDesc,
		Reg0084Live:         reg84Live,
		Reg0084LiveDesc:     liveDesc,
		Reg0084UpperBits:    reg84Live & 0xfc,
		DualStreamFlag:      dualFlag,
		ReadoutTopology:     topo,
		Spi8Hz:              le.Uint32(raw[0x018:0x01C]),
		ActiveSpi8Overrides: le.Uint32(raw[0x01C:0x020]),
		ActiveMMIOOverrides: le.Uint32(raw[0x020:0x024]),
		IMXPage0OK:          page0OK,
		IMXPage0AllZero:     page0OK && page0AllZero,
		SZInfoPtr:           szPtr,
		SZInfoPtrHex:        fmt.Sprintf("0x%016x", szPtr),
		RAMVDCnt:            le.Uint64(raw[0x038:0x040]),
		CTX:                 ctx,
		SH:                  sh,
		ModeSpec:            LookupIMX609Mode(ctx.ModeID),
		IMXPage0:            page0,
		IMXPage0Hex:         hex.EncodeToString(page0),
		IMXExtra:            decodeIMXRegSlice(raw[0x1B0:], exCnt, NKNProbeDgoMaxExtraRegs),
		SC2007Regs:          scRegs,
		LinkErrTotal:        errTot,
	}, nil
}

// TimingApplyMMIOReq matches nknprobe_mmio_ovr_req_t (16 B).
type TimingApplyMMIOReq struct {
	Addr uint64 `json:"addr"`
	Val  uint32 `json:"val"`
	Mask uint32 `json:"mask"`
}

// TimingApplySpi8Req matches nknprobe_spi8_ovr_req_t (8 B).
type TimingApplySpi8Req struct {
	Reg  uint16 `json:"reg"`
	Val  uint8  `json:"val"`
	Mask uint8  `json:"mask"`
}

// TimingApplyRequest matches nknprobe_timing_apply_req_t (0xA0 = 160 B).
type TimingApplyRequest struct {
	TTLVDs     uint32               `json:"ttl_vds"`
	FallbackMs uint32               `json:"fallback_ms"`
	Flags      uint32               `json:"flags"`
	MMIO       []TimingApplyMMIOReq `json:"mmio,omitempty"`
	Spi8       []TimingApplySpi8Req `json:"spi8,omitempty"`
}

// EncodeTimingApplyRequest serializes a TimingApplyRequest to exact 0xA0-byte LE wire format.
func EncodeTimingApplyRequest(req TimingApplyRequest) ([]byte, error) {
	if uint32(len(req.MMIO)) > NKNProbeTApplyMaxMMIOOvr {
		return nil, fmt.Errorf("too many MMIO overrides %d (max %d)", len(req.MMIO), NKNProbeTApplyMaxMMIOOvr)
	}
	if uint32(len(req.Spi8)) > NKNProbeTApplyMaxSpi8Ovr {
		return nil, fmt.Errorf("too many SPI8 overrides %d (max %d)", len(req.Spi8), NKNProbeTApplyMaxSpi8Ovr)
	}
	if req.TTLVDs > NKNProbeTApplyMaxTTL {
		return nil, fmt.Errorf("ttl_vds %d exceeds hard max %d", req.TTLVDs, NKNProbeTApplyMaxTTL)
	}
	if req.FallbackMs > NKNProbeTApplyMaxFallbkMs {
		return nil, fmt.Errorf("fallback_ms %d exceeds hard max %d", req.FallbackMs, NKNProbeTApplyMaxFallbkMs)
	}
	for _, s := range req.Spi8 {
		if bad, why := IsDoNotTouchIMX609Reg(s.Reg); bad {
			return nil, fmt.Errorf("refusing DO-NOT-TOUCH SPI8 reg 0x%04x: %s", s.Reg, why)
		}
	}

	buf := make([]byte, NKNProbeTApplySize)
	le := binary.LittleEndian
	le.PutUint32(buf[0x00:], NKNProbeTApplyMagic)
	le.PutUint32(buf[0x04:], NKNProbeTApplyVersion)
	le.PutUint32(buf[0x08:], req.TTLVDs)
	le.PutUint32(buf[0x0C:], req.FallbackMs)
	le.PutUint32(buf[0x10:], uint32(len(req.MMIO)))
	le.PutUint32(buf[0x14:], uint32(len(req.Spi8)))
	le.PutUint32(buf[0x18:], req.Flags)
	for i, m := range req.MMIO {
		off := 0x20 + i*16
		le.PutUint64(buf[off:], m.Addr)
		le.PutUint32(buf[off+8:], m.Val)
		le.PutUint32(buf[off+12:], m.Mask)
	}
	for i, s := range req.Spi8 {
		off := 0x60 + i*8
		le.PutUint16(buf[off:], s.Reg)
		buf[off+2] = s.Val
		buf[off+3] = s.Mask
	}
	return buf, nil
}

// DecodeTimingApplyRequest parses a 0xA0-byte nknprobe_timing_apply_req_t payload.
func DecodeTimingApplyRequest(raw []byte) (*TimingApplyRequest, error) {
	if len(raw) < int(NKNProbeTApplySize) {
		return nil, fmt.Errorf("timing apply req too short: %dB < %dB", len(raw), NKNProbeTApplySize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNProbeTApplyMagic {
		return nil, fmt.Errorf("timing apply req bad magic 0x%08x (want 0x%08x \"TPLY\")", magic, NKNProbeTApplyMagic)
	}
	mmioN := le.Uint32(raw[0x10:0x14])
	if mmioN > NKNProbeTApplyMaxMMIOOvr {
		mmioN = NKNProbeTApplyMaxMMIOOvr
	}
	spiN := le.Uint32(raw[0x14:0x18])
	if spiN > NKNProbeTApplyMaxSpi8Ovr {
		spiN = NKNProbeTApplyMaxSpi8Ovr
	}
	req := &TimingApplyRequest{
		TTLVDs:     le.Uint32(raw[0x08:0x0C]),
		FallbackMs: le.Uint32(raw[0x0C:0x10]),
		Flags:      le.Uint32(raw[0x18:0x1C]),
	}
	for i := uint32(0); i < mmioN; i++ {
		off := 0x20 + int(i)*16
		req.MMIO = append(req.MMIO, TimingApplyMMIOReq{
			Addr: le.Uint64(raw[off : off+8]),
			Val:  le.Uint32(raw[off+8 : off+12]),
			Mask: le.Uint32(raw[off+12 : off+16]),
		})
	}
	for i := uint32(0); i < spiN; i++ {
		off := 0x60 + int(i)*8
		req.Spi8 = append(req.Spi8, TimingApplySpi8Req{
			Reg:  le.Uint16(raw[off : off+2]),
			Val:  raw[off+2],
			Mask: raw[off+3],
		})
	}
	return req, nil
}

// TimingApplyMMIOResp matches nknprobe_mmio_ovr_resp_t (16 B).
type TimingApplyMMIOResp struct {
	Addr          uint64 `json:"addr"`
	AddrHex       string `json:"addr_hex"`
	OrigVal       uint32 `json:"orig_val"`
	OrigValHex    string `json:"orig_val_hex"`
	AppliedVal    uint32 `json:"applied_val"`
	AppliedValHex string `json:"applied_val_hex"`
}

// TimingApplySpi8Resp matches nknprobe_spi8_ovr_resp_t (8 B).
type TimingApplySpi8Resp struct {
	Reg        uint16 `json:"reg"`
	RegHex     string `json:"reg_hex"`
	OrigVal    uint8  `json:"orig_val"`
	OrigHex    string `json:"orig_val_hex"`
	AppliedVal uint8  `json:"applied_val"`
	AppliedHex string `json:"applied_val_hex"`
	SlotIdx    uint8  `json:"slot_idx"`
}

// TimingApplyResponse matches nknprobe_timing_apply_resp_t (0xA0 = 160 B).
type TimingApplyResponse struct {
	Magic           uint32                `json:"magic"`
	Version         uint32                `json:"version"`
	TTLVDs          uint32                `json:"ttl_vds"`
	VDSeqArmed      uint32                `json:"vd_seq_armed"`
	MMIOApplied     uint32                `json:"mmio_applied"`
	Spi8Applied     uint32                `json:"spi8_applied"`
	ActiveMMIOTotal uint32                `json:"active_mmio_total"`
	ActiveSpi8Total uint32                `json:"active_spi8_total"`
	MMIO            []TimingApplyMMIOResp `json:"mmio,omitempty"`
	Spi8            []TimingApplySpi8Resp `json:"spi8,omitempty"`
	ErrAbortFlag    bool                  `json:"err_abort_flag,omitempty"`
}

// EncodeTimingApplyResponse serializes a TimingApplyResponse to exact 0xA0-byte LE wire format.
func EncodeTimingApplyResponse(r *TimingApplyResponse) []byte {
	buf := make([]byte, NKNProbeTApplySize)
	le := binary.LittleEndian
	magic := r.Magic
	if magic == 0 {
		magic = NKNProbeTApplyMagic
	}
	ver := r.Version
	if ver == 0 {
		ver = NKNProbeTApplyVersion
	}
	le.PutUint32(buf[0x00:], magic)
	le.PutUint32(buf[0x04:], ver)
	le.PutUint32(buf[0x08:], r.TTLVDs)
	le.PutUint32(buf[0x0C:], r.VDSeqArmed)
	mmioN := uint32(len(r.MMIO))
	if mmioN > NKNProbeTApplyMaxMMIOOvr {
		mmioN = NKNProbeTApplyMaxMMIOOvr
	}
	spiN := uint32(len(r.Spi8))
	if spiN > NKNProbeTApplyMaxSpi8Ovr {
		spiN = NKNProbeTApplyMaxSpi8Ovr
	}
	le.PutUint32(buf[0x10:], mmioN)
	le.PutUint32(buf[0x14:], spiN)
	le.PutUint32(buf[0x18:], r.ActiveMMIOTotal)
	le.PutUint32(buf[0x1C:], r.ActiveSpi8Total)
	for i := uint32(0); i < mmioN; i++ {
		off := 0x20 + int(i)*16
		le.PutUint64(buf[off:], r.MMIO[i].Addr)
		le.PutUint32(buf[off+8:], r.MMIO[i].OrigVal)
		le.PutUint32(buf[off+12:], r.MMIO[i].AppliedVal)
	}
	for i := uint32(0); i < spiN; i++ {
		off := 0x60 + int(i)*8
		le.PutUint16(buf[off:], r.Spi8[i].Reg)
		buf[off+2] = r.Spi8[i].OrigVal
		buf[off+3] = r.Spi8[i].AppliedVal
		buf[off+4] = r.Spi8[i].SlotIdx
	}
	return buf
}

// DecodeTimingApplyResponse parses a 0xA0-byte nknprobe_timing_apply_resp_t payload.
func DecodeTimingApplyResponse(raw []byte) (*TimingApplyResponse, error) {
	if len(raw) < int(NKNProbeTApplySize) {
		return nil, fmt.Errorf("timing apply resp too short: %dB < %dB", len(raw), NKNProbeTApplySize)
	}
	le := binary.LittleEndian
	magic := le.Uint32(raw[0x00:0x04])
	if magic != NKNProbeTApplyMagic {
		return nil, fmt.Errorf("timing apply resp bad magic 0x%08x (want 0x%08x \"TPLY\")", magic, NKNProbeTApplyMagic)
	}
	mmioN := le.Uint32(raw[0x10:0x14])
	if mmioN > NKNProbeTApplyMaxMMIOOvr {
		mmioN = NKNProbeTApplyMaxMMIOOvr
	}
	spiN := le.Uint32(raw[0x14:0x18])
	if spiN > NKNProbeTApplyMaxSpi8Ovr {
		spiN = NKNProbeTApplyMaxSpi8Ovr
	}
	resp := &TimingApplyResponse{
		Magic:           magic,
		Version:         le.Uint32(raw[0x04:0x08]),
		TTLVDs:          le.Uint32(raw[0x08:0x0C]),
		VDSeqArmed:      le.Uint32(raw[0x0C:0x10]),
		MMIOApplied:     mmioN,
		Spi8Applied:     spiN,
		ActiveMMIOTotal: le.Uint32(raw[0x18:0x1C]),
		ActiveSpi8Total: le.Uint32(raw[0x1C:0x20]),
	}
	for i := uint32(0); i < mmioN; i++ {
		off := 0x20 + int(i)*16
		addr := le.Uint64(raw[off : off+8])
		orig := le.Uint32(raw[off+8 : off+12])
		app := le.Uint32(raw[off+12 : off+16])
		resp.MMIO = append(resp.MMIO, TimingApplyMMIOResp{
			Addr:          addr,
			AddrHex:       fmt.Sprintf("0x%08x", addr),
			OrigVal:       orig,
			OrigValHex:    fmt.Sprintf("0x%08x", orig),
			AppliedVal:    app,
			AppliedValHex: fmt.Sprintf("0x%08x", app),
		})
	}
	for i := uint32(0); i < spiN; i++ {
		off := 0x60 + int(i)*8
		reg := le.Uint16(raw[off : off+2])
		orig := raw[off+2]
		app := raw[off+3]
		resp.Spi8 = append(resp.Spi8, TimingApplySpi8Resp{
			Reg:        reg,
			RegHex:     fmt.Sprintf("0x%04x", reg),
			OrigVal:    orig,
			OrigHex:    fmt.Sprintf("0x%02x", orig),
			AppliedVal: app,
			AppliedHex: fmt.Sprintf("0x%02x", app),
			SlotIdx:    raw[off+4],
		})
	}
	return resp, nil
}

// ============================================================================
// SLVS-EC Error Delta Helpers & ProbeClient RPC Methods (CMD 14..17)
// ============================================================================

func isSLVSECErrorRegAddr(addr uint64) bool {
	switch addr {
	case SC2007SLVSECL0GlobalErr, SC2007SLVSECL1GlobalErr,
		SC2007SLVSECL0ECCErr, SC2007SLVSECL1ECCErr,
		SC2007SLVSECL0LaneErr, SC2007SLVSECL1LaneErr,
		SC2007SLVSECL0FIFOErr, SC2007SLVSECL1FIFOErr:
		return true
	default:
		return false
	}
}

// ExtractSLVSECErrorMap extracts the 8 verified SC2007 SLVS-EC PHY/ECC/Lane/FIFO
// error register values from a fault-guarded register snapshot slice.
func ExtractSLVSECErrorMap(regs []CMOSSnapReg) map[uint64]uint32 {
	out := make(map[uint64]uint32)
	for _, r := range regs {
		if r.Faulted || !isSLVSECErrorRegAddr(r.Addr) {
			continue
		}
		out[r.Addr] = r.Val
	}
	return out
}

// ComputeSLVSECErrorDelta detects newly-asserted error bits or incremented error
// words across all 8 verified SC2007 SLVS-EC error status registers.
func ComputeSLVSECErrorDelta(before, after map[uint64]uint32) (uint64, []string) {
	var total uint64
	var details []string
	var addrs []uint64
	for a := range after {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
	for _, a := range addrs {
		vAfter := after[a]
		vBefore := before[a]
		newBits := vAfter &^ vBefore
		if newBits != 0 {
			total += uint64(popcount32(newBits))
			details = append(details, fmt.Sprintf("0x%08x: 0x%08x->0x%08x (new=0x%08x)", a, vBefore, vAfter, newBits))
		} else if vAfter > vBefore {
			total += uint64(vAfter - vBefore)
			details = append(details, fmt.Sprintf("0x%08x: 0x%08x->0x%08x", a, vBefore, vAfter))
		}
	}
	return total, details
}

func popcount32(v uint32) int {
	n := 0
	for v != 0 {
		v &= v - 1
		n++
	}
	return n
}

// Spi8DumpRange executes CMD_SPI8_DUMP_RANGE (14), automatically chunking <= 3840 B
// per RPC so full IMX609 register pages can be dumped cleanly without sniffer ring noise.
func (c *ProbeClient) Spi8DumpRange(startReg uint16, byteLen uint32) (*Spi8DumpReport, error) {
	if byteLen == 0 {
		return nil, fmt.Errorf("spi8-dump length must be >= 1")
	}
	if uint32(startReg)+byteLen > 0x10000 {
		return nil, fmt.Errorf("spi8-dump range 0x%04x+0x%x overflows 16-bit IMX609 address space", startReg, byteLen)
	}
	all := make([]byte, 0, byteLen)
	var off uint32
	for off < byteLen {
		chunk := byteLen - off
		if chunk > NKNProbePayloadMax {
			chunk = NKNProbePayloadMax
		}
		_, pay, err := c.Submit(NKNPrbCmdSpi8DumpRange, 0, [4]uint64{uint64(uint32(startReg) + off), uint64(chunk)}, nil)
		if err != nil {
			return nil, err
		}
		if uint32(len(pay)) < chunk {
			return nil, fmt.Errorf("spi8-dump 0x%04x short reply: got %dB want %dB", uint32(startReg)+off, len(pay), chunk)
		}
		all = append(all, pay[:chunk]...)
		off += chunk
	}
	return BuildSpi8DumpReport(startReg, all), nil
}

// MeasureTiming executes CMD_TIMING_MEASURE (15) to measure live VD/SOF/EOF timing
// and capture fault-guarded SC2007 TG, SLVS-EC error, and IMX609 timing registers.
func (c *ProbeClient) MeasureTiming(sampleFrames, timeoutMs uint32) (*TimingReport, error) {
	if sampleFrames > NKNProbeTimingMaxSamples {
		sampleFrames = NKNProbeTimingMaxSamples
	}
	if timeoutMs > 5000 {
		timeoutMs = 5000
	}
	// Ensure mailbox host timeout exceeds firmware measurement window.
	origTimeout := c.CmdTimeout
	minHostTimeout := time.Duration(timeoutMs+2500) * time.Millisecond
	if minHostTimeout > c.CmdTimeout {
		c.CmdTimeout = minHostTimeout
		defer func() { c.CmdTimeout = origTimeout }()
	}
	_, pay, err := c.Submit(NKNPrbCmdTimingMeasure, 0, [4]uint64{uint64(sampleFrames), uint64(timeoutMs)}, nil)
	if err != nil {
		return nil, err
	}
	return DecodeTimingReport(pay)
}

// ReadDGOState executes CMD_DGO_STATE (16) for an atomic DGO & stream topology snapshot.
func (c *ProbeClient) ReadDGOState() (*DGOStateReport, error) {
	_, pay, err := c.Submit(NKNPrbCmdDgoState, 0, [4]uint64{}, nil)
	if err != nil {
		return nil, err
	}
	return DecodeDGOStateReport(pay)
}

// ApplyTimingTTL executes CMD_TIMING_APPLY_TTL (17) with hard firmware TTL auto-restore.
func (c *ProbeClient) ApplyTimingTTL(req TimingApplyRequest) (*TimingApplyResponse, error) {
	wireReq, err := EncodeTimingApplyRequest(req)
	if err != nil {
		return nil, err
	}
	hdr, pay, err := c.Submit(NKNPrbCmdTimingApply, req.Flags, [4]uint64{}, wireReq)
	if err != nil {
		return nil, err
	}
	resp, err := DecodeTimingApplyResponse(pay)
	if err != nil {
		return nil, err
	}
	resp.ErrAbortFlag = (hdr.OvlState & NKNPrbStTimingErrAbort) != 0
	return resp, nil
}

// ============================================================================
// Automated Single-Stream DGO Discovery Engine (`z8 cmos dgo-single-scan`)
// ============================================================================

// DgoSingleScanOptions configures `nknopen z8 cmos dgo-single-scan`.
type DgoSingleScanOptions struct {
	Profile     string // "safe", "broad", or "custom"
	CustomRegs  string // required when Profile == "custom"
	VDSync      bool
	TTLVDs      uint32 // default 6
	SettleDelay time.Duration
	CaptureMode string // "l1-bayer", "sdram-nef", or "none"
	RawSlot     uint32 // 0xF068 slot for l1-bayer (default 3)
	RawMode     uint32 // 0xF068 mode (0 or 1)
	ChunkSize   uint32 // 0xF069 chunk size
	Partial64   bool   // for sdram-nef: 0x9431 + 0x90C3
	OutDir      string
	Progress    io.Writer
}

// DgoSingleScanStep records one baseline or candidate probe point.
type DgoSingleScanStep struct {
	Index           int                   `json:"index"`
	Label           string                `json:"label"`
	IsBaseline      bool                  `json:"is_baseline"`
	Candidate       *DGOCandidate         `json:"candidate,omitempty"`
	WriteRes        *Spi8WriteResult      `json:"write_result,omitempty"`
	PostReg0084Live string                `json:"post_reg0084_live,omitempty"`
	PostTopology    string                `json:"post_topology,omitempty"`
	LinkErrDelta    uint64                `json:"link_err_delta"`
	LinkErrDetails  []string              `json:"link_err_details,omitempty"`
	OutFile         string                `json:"out_file,omitempty"`
	BayerStats      *BayerDGOStats        `json:"bayer_dgo_stats,omitempty"`
	Integrity       *FrameIntegrityReport `json:"frame_integrity,omitempty"`
	NEF             *SDRAMCaptureResult   `json:"sdram_nef,omitempty"`
	Classification  DGOClassification     `json:"classification"`
	Error           string                `json:"error,omitempty"`
	ElapsedMs       int64                 `json:"elapsed_ms"`
}

// DgoSingleScanReport is written to `dgo_single_report.json` after RunDgoSingleScan.
type DgoSingleScanReport struct {
	StartedAt     string              `json:"started_at"`
	CompletedAt   string              `json:"completed_at,omitempty"`
	Profile       string              `json:"profile"`
	CaptureMode   string              `json:"capture_mode"`
	VDSync        bool                `json:"vd_sync"`
	TTLVDs        uint32              `json:"ttl_vds"`
	OutDir        string              `json:"out_dir,omitempty"`
	ReportFile    string              `json:"report_file,omitempty"`
	InitialState  *DGOStateReport     `json:"initial_state,omitempty"`
	BaseLCG       *DgoSingleScanStep  `json:"base_lcg,omitempty"`
	BaseHCG       *DgoSingleScanStep  `json:"base_hcg,omitempty"`
	Steps         []DgoSingleScanStep `json:"steps"`
	RankedHits    []DgoSingleScanStep `json:"ranked_hits,omitempty"`
	HitCount      int                 `json:"hit_count"`
	RestoredOK    bool                `json:"restored_ok"`
	RestoredCount uint32              `json:"restored_count"`
	RestoreError  string              `json:"restore_error,omitempty"`
	ScanError     string              `json:"scan_error,omitempty"`
}

// ResolveDGOScanCandidates resolves profile ("safe"|"broad"|"custom") + validates blacklist.
func ResolveDGOScanCandidates(profile, customSpec string) ([]DGOCandidate, error) {
	p := strings.ToLower(strings.TrimSpace(profile))
	if p == "" {
		p = "safe"
	}
	var cands []DGOCandidate
	var err error
	switch p {
	case "safe", "broad":
		cands, err = BuiltinDGOCandidateProfile(p)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(customSpec) != "" {
			extra, eerr := ParseCustomDGORegs(customSpec)
			if eerr != nil {
				return nil, eerr
			}
			cands = append(cands, extra...)
		}
	case "custom":
		cands, err = ParseCustomDGORegs(customSpec)
		if err != nil {
			return nil, fmt.Errorf("custom profile requires valid --regs: %w", err)
		}
	default:
		return nil, fmt.Errorf("invalid --profile %q (want safe|broad|custom)", profile)
	}
	if err := ValidateDGOCandidates(cands); err != nil {
		return nil, err
	}
	return cands, nil
}

// RunDgoSingleScan executes the Automated Single-Stream DGO Discovery Engine:
// captures Base-LCG (0x0084=0x00) and Base-HCG (0x0084=0x01) references plus
// initial SLVS-EC error counters, probes each safe candidate with VD-sync + TTL
// auto-restore + guaranteed defer Spi8Restore, classifies Bayer frames, and saves
// ranked hits to `dgo_single_report.json`.
func (c *ProbeClient) RunDgoSingleScan(ctx context.Context, opts DgoSingleScanOptions) (report *DgoSingleScanReport, retErr error) {
	cands, err := ResolveDGOScanCandidates(opts.Profile, opts.CustomRegs)
	if err != nil {
		return nil, err
	}
	cmode := strings.ToLower(strings.TrimSpace(opts.CaptureMode))
	if cmode == "" {
		cmode = "l1-bayer"
	}
	switch cmode {
	case "l1-bayer", "sdram-nef", "none":
	default:
		return nil, fmt.Errorf("invalid --capture-mode %q (want l1-bayer|sdram-nef|none)", opts.CaptureMode)
	}
	rawSlot := opts.RawSlot
	if rawSlot == 0 {
		rawSlot = DefaultRawPullSlot
	}
	if cmode == "l1-bayer" {
		if err := ValidateRawBufSlot(rawSlot); err != nil {
			return nil, fmt.Errorf("l1-bayer slot: %w", err)
		}
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultRawPullChunk
	}
	ttl := opts.TTLVDs
	if ttl == 0 {
		ttl = 6
	}
	if ttl > NKNProbeTApplyMaxTTL {
		ttl = NKNProbeTApplyMaxTTL
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("create out-dir %s: %w", opts.OutDir, err)
		}
	}

	prof := strings.ToLower(strings.TrimSpace(opts.Profile))
	if prof == "" {
		prof = "safe"
	}
	report = &DgoSingleScanReport{
		StartedAt:   time.Now().UTC().Format(time.RFC3339),
		Profile:     prof,
		CaptureMode: cmode,
		VDSync:      opts.VDSync,
		TTLVDs:      ttl,
		OutDir:      opts.OutDir,
	}

	// Defer #1 (runs LAST): rank results and write dgo_single_report.json.
	defer func() {
		report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		if retErr != nil && report.ScanError == "" {
			report.ScanError = retErr.Error()
		}
		ranked := append([]DgoSingleScanStep(nil), report.Steps...)
		sort.SliceStable(ranked, func(i, j int) bool {
			return ranked[i].Classification.Score > ranked[j].Classification.Score
		})
		report.RankedHits = ranked
		hits := 0
		for _, s := range report.Steps {
			if s.Classification.Verdict == DGOVerdictFusedDGO ||
				s.Classification.Verdict == DGOVerdictInterleavedDGO ||
				s.Classification.Verdict == DGOVerdictFormatChange {
				hits++
			}
		}
		report.HitCount = hits
		if opts.OutDir != "" {
			repPath := filepath.Join(opts.OutDir, "dgo_single_report.json")
			report.ReportFile = repPath
			if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
				_ = os.WriteFile(repPath, append(raw, '\n'), 0o644)
			}
		}
	}()

	// Defer #2 (runs FIRST): unconditionally restore all SPI8/MMIO overrides.
	wroteAny := false
	defer func() {
		if !wroteAny {
			report.RestoredOK = true
			return
		}
		if opts.Progress != nil {
			fmt.Fprintln(opts.Progress, "[dgo-single-scan] Restoring all IMX609 SPI8 overrides...")
		}
		cnt, rerr := c.Spi8Restore(NKNProbeRestoreAll)
		if rerr != nil {
			report.RestoredOK = false
			report.RestoreError = rerr.Error()
			if retErr == nil {
				retErr = fmt.Errorf("dgo-single-scan restore failed: %w", rerr)
			} else {
				retErr = fmt.Errorf("%w (AND restore failed: %v)", retErr, rerr)
			}
			return
		}
		report.RestoredOK = true
		report.RestoredCount = cnt
	}()

	initState, err := c.ReadDGOState()
	if err != nil {
		return report, fmt.Errorf("initial CMD_DGO_STATE failed: %w", err)
	}
	report.InitialState = initState
	prevErrMap := ExtractSLVSECErrorMap(initState.SC2007Regs)

	var baseHdr *RawBufHeader
	// In dgo-single-scan, allow clean bit-depth upgrades (e.g. 12b -> 14b/16b) to be
	// classified as HIT_FORMAT_CHANGE / HIT_FUSED_DGO instead of OutOfRange corruption.
	const maxValidADU uint16 = 0

	captureAndAnalyze := func(step *DgoSingleScanStep, fileStem string) error {
		switch cmode {
		case "none":
			return nil
		case "l1-bayer":
			var rawRes *RawPullResult
			cerr := c.withMaint(func() error {
				var perr error
				rawRes, perr = PullRawBuffer(c.sess, c.b, RawPullOptions{
					Slot:      rawSlot,
					Mode:      opts.RawMode,
					ChunkSize: chunkSize,
				})
				return perr
			})
			if cerr != nil {
				return fmt.Errorf("l1-bayer capture (%s): %w", step.Label, cerr)
			}
			if baseHdr == nil {
				hcp := rawRes.Header
				baseHdr = &hcp
			}
			if rawRes.Header.Format != 5 && uint64(rawRes.Header.Pitch) >= uint64(rawRes.Header.Width)*2 {
				hintBits := 0
				if rawRes.Header.Format == 0 {
					hintBits = 14
				}
				if bStats, berr := AnalyzeBayerDGO(rawRes.Data, rawRes.Header.Width, rawRes.Header.Height, rawRes.Header.Pitch, hintBits); berr == nil {
					step.BayerStats = bStats
				}
				step.Integrity = AnalyzeFrameIntegrity(rawRes.Data, rawRes.Header, baseHdr, maxValidADU)
			}
			if opts.OutDir != "" {
				p := filepath.Join(opts.OutDir, fileStem+".raw")
				if werr := os.WriteFile(p, rawRes.Data, 0o644); werr != nil {
					return fmt.Errorf("write %s: %w", p, werr)
				}
				step.OutFile = p
			}
			return nil
		case "sdram-nef":
			nefRes, cerr := CaptureSDRAMNEF(c.sess, c.b, SDRAMCaptureOptions{
				UsePartial64: opts.Partial64,
			})
			if cerr != nil {
				return fmt.Errorf("sdram-nef capture (%s): %w", step.Label, cerr)
			}
			if opts.OutDir != "" {
				ext := ".nef"
				if nefRes.FormatHint == "JPEG" {
					ext = ".jpg"
				}
				p := filepath.Join(opts.OutDir, fileStem+ext)
				if werr := os.WriteFile(p, nefRes.Data, 0o644); werr != nil {
					return fmt.Errorf("write %s: %w", p, werr)
				}
				nefRes.OutFile = p
				step.OutFile = p
			}
			step.NEF = nefRes
			return nil
		}
		return nil
	}

	waitSettle := func() error {
		if opts.SettleDelay <= 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opts.SettleDelay):
			return nil
		}
	}

	runBaseline := func(label string, reg84Val uint8, stem string) (*DgoSingleScanStep, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t0 := time.Now()
		st := &DgoSingleScanStep{
			Label:      label,
			IsBaseline: true,
			Candidate: &DGOCandidate{
				Reg: 0x0084, RegHex: "0x0084",
				Val: reg84Val, ValHex: fmt.Sprintf("0x%02x", reg84Val),
				Mask: 0xff, MaskHex: "0xff", Name: "DGO_CTRL",
				Rationale: "reference baseline " + label,
			},
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[dgo-single-scan] Capturing %s (0x0084 <= 0x%02x)...\n", label, reg84Val)
		}
		wroteAny = true
		wres, werr := c.Spi8Write(Spi8WriteOptions{
			Reg:    0x0084,
			Val:    reg84Val,
			Mask:   0xff,
			VDSync: opts.VDSync,
			TTLVDs: ttl,
		})
		if werr != nil {
			return st, fmt.Errorf("%s spi8-write 0x0084=0x%02x: %w", label, reg84Val, werr)
		}
		st.WriteRes = wres
		if err := waitSettle(); err != nil {
			return st, err
		}
		if postSt, serr := c.ReadDGOState(); serr == nil {
			st.PostReg0084Live = postSt.Reg0084LiveDesc
			st.PostTopology = postSt.ReadoutTopology
			curErr := ExtractSLVSECErrorMap(postSt.SC2007Regs)
			st.LinkErrDelta, st.LinkErrDetails = ComputeSLVSECErrorDelta(prevErrMap, curErr)
			prevErrMap = curErr
		}
		if cerr := captureAndAnalyze(st, stem); cerr != nil {
			st.Error = cerr.Error()
			st.ElapsedMs = time.Since(t0).Milliseconds()
			return st, cerr
		}
		_, _ = c.Spi8Restore(0x0084)
		st.ElapsedMs = time.Since(t0).Milliseconds()
		return st, nil
	}

	// Capture Base-LCG (0x0084=0x00) and Base-HCG (0x0084=0x01).
	baseLCGStep, err := runBaseline("base_lcg", 0x00, "base00_lcg")
	report.BaseLCG = baseLCGStep
	if err != nil {
		return report, err
	}
	baseHCGStep, err := runBaseline("base_hcg", 0x01, "base01_hcg")
	report.BaseHCG = baseHCGStep
	if err != nil {
		return report, err
	}

	var baseLCGStats, baseHCGStats *BayerDGOStats
	if baseLCGStep != nil {
		baseLCGStats = baseLCGStep.BayerStats
	}
	if baseHCGStep != nil {
		baseHCGStats = baseHCGStep.BayerStats
	}

	// Probe every candidate register/value cleanly.
	for i, cand := range cands {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		t0 := time.Now()
		candCopy := cand
		step := DgoSingleScanStep{
			Index:     i + 1,
			Label:     fmt.Sprintf("reg_%04x_val_%02x", cand.Reg, cand.Val),
			Candidate: &candCopy,
		}
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[dgo-single-scan] [%d/%d] %s (%s) <= %s (mask=%s, ttl=%d)...\n",
				i+1, len(cands), cand.RegHex, cand.Name, cand.ValHex, cand.MaskHex, ttl)
		}
		wroteAny = true
		wres, werr := c.Spi8Write(Spi8WriteOptions{
			Reg:    cand.Reg,
			Val:    cand.Val,
			Mask:   cand.Mask,
			VDSync: opts.VDSync,
			TTLVDs: ttl,
		})
		if werr != nil {
			step.Error = werr.Error()
			step.Classification = DGOClassification{Verdict: DGOVerdictLinkErr, Score: 0, Reason: "spi8-write error: " + werr.Error()}
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			continue
		}
		step.WriteRes = wres

		if err := waitSettle(); err != nil {
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			return report, err
		}

		if postSt, serr := c.ReadDGOState(); serr == nil {
			step.PostReg0084Live = postSt.Reg0084LiveDesc
			step.PostTopology = postSt.ReadoutTopology
			curErr := ExtractSLVSECErrorMap(postSt.SC2007Regs)
			step.LinkErrDelta, step.LinkErrDetails = ComputeSLVSECErrorDelta(prevErrMap, curErr)
			prevErrMap = curErr
		}

		stem := fmt.Sprintf("cand%03d_reg%04x_val%02x", i+1, cand.Reg, cand.Val)
		if cerr := captureAndAnalyze(&step, stem); cerr != nil {
			step.Error = cerr.Error()
			step.Classification = DGOClassification{Verdict: DGOVerdictLinkErr, Score: 0, Reason: "capture failed: " + cerr.Error()}
		} else {
			step.Classification = ClassifySingleStreamDGO(baseLCGStats, baseHCGStats, step.BayerStats, step.Integrity, step.LinkErrDelta)
		}

		_, _ = c.Spi8Restore(uint32(cand.Reg))
		step.ElapsedMs = time.Since(t0).Milliseconds()
		report.Steps = append(report.Steps, step)
	}

	return report, nil
}

// ============================================================================
// Live Readout Timing Audit & Speedup Sweeper (`timing-audit` / `timing-probe`)
// ============================================================================

// TimingAuditReport combines CMD_TIMING_MEASURE live telemetry with RE A/C idle-tick analysis.
type TimingAuditReport struct {
	CapturedAt    string                `json:"captured_at"`
	Measure       *TimingReport         `json:"measure"`
	ModeSpec      *IMX609ModeSpec       `json:"mode_spec,omitempty"`
	LiveTGHMAX    uint32                `json:"live_tg_hmax_ticks"`
	LiveTGHMAXRaw uint32                `json:"live_tg_hmax_raw,omitempty"`
	LiveTGVMAX    uint32                `json:"live_tg_vmax_lines"`
	LiveTGVMAXRaw uint32                `json:"live_tg_vmax_raw,omitempty"`
	LiveIMXVMAX   uint16                `json:"live_imx_vmax"`
	LinkErrTotal  uint64                `json:"link_err_total"`
	Budget        *TimingBudgetAnalysis `json:"budget"`
}

func extractLiveTGAndIMXTiming(rep *TimingReport) (tgHMAX, tgHMAXRaw, tgVMAX, tgVMAXRaw uint32, imxVMAX uint16) {
	if rep == nil {
		return 0, 0, 0, 0, 0
	}
	for _, r := range rep.TGRegs {
		if r.Faulted {
			continue
		}
		switch r.Addr {
		case SC2007TGCh1HMAXAddr:
			tgHMAXRaw = r.Val
			if v := r.Val & 0xffff; v > 0 {
				tgHMAX = v + 1
			}
		case SC2007TGCh1VMAXAddr:
			tgVMAXRaw = r.Val
			if r.Val > 0 {
				tgVMAX = r.Val + 1
			}
		}
	}
	var lo, hi uint8
	var haveLo, haveHi bool
	for _, ir := range rep.IMXTimingRegs {
		if !ir.OK {
			continue
		}
		if ir.Reg == 0x0b39 {
			lo, haveLo = ir.Val, true
		} else if ir.Reg == 0x0b3a {
			hi, haveHi = ir.Val, true
		}
	}
	if haveLo && haveHi {
		imxVMAX = uint16(lo) | (uint16(hi) << 8)
	}
	return tgHMAX, tgHMAXRaw, tgVMAX, tgVMAXRaw, imxVMAX
}

// BuildTimingAuditReport builds a TimingAuditReport from a decoded TimingReport.
func BuildTimingAuditReport(meas *TimingReport) *TimingAuditReport {
	if meas == nil {
		return nil
	}
	spec := LookupIMX609Mode(meas.CtxMode)
	tgHMAX, tgHMAXRaw, tgVMAX, tgVMAXRaw, imxVMAX := extractLiveTGAndIMXTiming(meas)

	effHMAX := tgHMAX
	if effHMAX == 0 {
		effHMAX = uint32(meas.CtxHMAX)
	}
	effVMAX := tgVMAX
	if effVMAX == 0 {
		effVMAX = uint32(meas.CtxVMAX)
	}
	budget := ComputeTimingBudget(spec, effHMAX, effVMAX,
		float64(meas.VDPeriodAvgUs), float64(meas.SOFToEOFAvgUs), float64(meas.VBlankAvgUs))

	errMap := ExtractSLVSECErrorMap(meas.LinkErrRegs)
	var errTot uint64
	for _, v := range errMap {
		errTot += uint64(v)
	}

	return &TimingAuditReport{
		CapturedAt:    time.Now().UTC().Format(time.RFC3339),
		Measure:       meas,
		ModeSpec:      spec,
		LiveTGHMAX:    tgHMAX,
		LiveTGHMAXRaw: tgHMAXRaw,
		LiveTGVMAX:    tgVMAX,
		LiveTGVMAXRaw: tgVMAXRaw,
		LiveIMXVMAX:   imxVMAX,
		LinkErrTotal:  errTot,
		Budget:        budget,
	}
}

// RunTimingAudit calls CMD_TIMING_MEASURE and computes the full idle H/V tick audit.
func (c *ProbeClient) RunTimingAudit(sampleFrames, timeoutMs uint32) (*TimingAuditReport, error) {
	meas, err := c.MeasureTiming(sampleFrames, timeoutMs)
	if err != nil {
		return nil, err
	}
	return BuildTimingAuditReport(meas), nil
}

func imxRegPairU16(regs []IMX609RegRead, loReg, hiReg uint16) (uint16, bool) {
	var lo, hi uint8
	var haveLo, haveHi bool
	for _, r := range regs {
		if !r.OK {
			continue
		}
		if r.Reg == loReg {
			lo, haveLo = r.Val, true
		} else if r.Reg == hiReg {
			hi, haveHi = r.Val, true
		}
	}
	if !haveLo || !haveHi {
		return 0, false
	}
	return uint16(lo) | (uint16(hi) << 8), true
}

// PrintTimingAudit renders a human-readable timing & idle-tick audit report to w,
// including live RAM VD counters, per-frame VD period samples, SC2007 0x15083000
// TG HMAX/VMAX registers, and decoded IMX609 timing registers.
func PrintTimingAudit(w io.Writer, rep *TimingAuditReport) {
	if w == nil || rep == nil || rep.Measure == nil || rep.Budget == nil {
		return
	}
	m := rep.Measure
	bg := rep.Budget
	fmt.Fprintf(w, "Nikon Z 8 IMX609 Readout Timing & Idle-Tick (\"空 ticks\") Audit (%s)\n", rep.CapturedAt)
	fmt.Fprintf(w, "  Mode                  : #%d %s (%db, dual_stream=%v)\n", bg.ModeID, bg.ModeName, bg.BitDepth, bg.DualStream)
	fmt.Fprintf(w, "  VD / RAM Counters     : vd_seq=%d->%d | ram_vd=%d->%d (phase=%d) | elapsed=%.2f ms (cntfrq=%d Hz)\n",
		m.VDSeqStart, m.VDSeqEnd, m.RAMVDStart, m.RAMVDEnd, m.RAMVDPhase, float64(m.ElapsedUs)/1000.0, m.CntFrqHz)
	medPart := ""
	if m.VDPeriodMedUs > 0 {
		medPart = fmt.Sprintf("med=%d us (%.2f fps), ", m.VDPeriodMedUs, 1e6/float64(m.VDPeriodMedUs))
	}
	fmt.Fprintf(w, "  Measured VD Period    : avg=%d us (%smin=%d max=%d, n=%d, flags=%v)\n",
		m.VDPeriodAvgUs, medPart, m.VDPeriodMinUs, m.VDPeriodMaxUs, m.SamplesCollected, m.FlagNames)
	if len(m.VDPeriodsUs) > 0 {
		parts := make([]string, len(m.VDPeriodsUs))
		for i, v := range m.VDPeriodsUs {
			parts[i] = strconv.FormatUint(uint64(v), 10)
		}
		fmt.Fprintf(w, "  VD Samples (us)       : [%s]\n", strings.Join(parts, ", "))
	}
	fmt.Fprintf(w, "  Measured SOF -> EOF   : avg=%d us (min=%d max=%d, n=%d) | V-blank=%d us\n",
		m.SOFToEOFAvgUs, m.SOFToEOFMinUs, m.SOFToEOFMaxUs, m.SOFSamples, m.VBlankAvgUs)
	tgHStr := fmt.Sprintf("%d", rep.LiveTGHMAX)
	if rep.LiveTGHMAXRaw != 0 {
		tgHStr = fmt.Sprintf("%d (0x%08x=0x%08x)", rep.LiveTGHMAX, SC2007TGCh1HMAXAddr, rep.LiveTGHMAXRaw)
	}
	tgVStr := fmt.Sprintf("%d", rep.LiveTGVMAX)
	if rep.LiveTGVMAXRaw != 0 {
		tgVStr = fmt.Sprintf("%d (0x%08x=0x%08x)", rep.LiveTGVMAX, SC2007TGCh1VMAXAddr, rep.LiveTGVMAXRaw)
	}
	fmt.Fprintf(w, "  Live Regs (72 MHz TG) : TG_HMAX=%s TG_VMAX=%s | CTX_HMAX=%d CTX_VMAX=%d | IMX_VMAX=0x%04x (%d)\n",
		tgHStr, tgVStr, m.CtxHMAX, m.CtxVMAX, rep.LiveIMXVMAX, rep.LiveIMXVMAX)
	if len(m.IMXTimingRegs) > 0 {
		var imxParts []string
		for _, r := range m.IMXTimingRegs {
			if !r.OK {
				continue
			}
			switch r.Reg {
			case 0x0043, 0x0084, 0x0018:
				imxParts = append(imxParts, fmt.Sprintf("%s=%s", r.Name, r.ValHex))
			}
		}
		if yh, ok := imxRegPairU16(m.IMXTimingRegs, 0x0021, 0x0022); ok {
			imxParts = append(imxParts, fmt.Sprintf("YH=%d", yh))
		}
		if w0, ok := imxRegPairU16(m.IMXTimingRegs, 0x015b, 0x015c); ok {
			imxParts = append(imxParts, fmt.Sprintf("SLVS_L0_W=%d", w0))
		}
		if w1, ok := imxRegPairU16(m.IMXTimingRegs, 0x0163, 0x0164); ok {
			imxParts = append(imxParts, fmt.Sprintf("SLVS_L1_W=%d", w1))
		}
		if dp, ok := imxRegPairU16(m.IMXTimingRegs, 0x061e, 0x061f); ok {
			imxParts = append(imxParts, fmt.Sprintf("DRAIN_PACE=%d", dp))
		}
		if len(imxParts) > 0 {
			fmt.Fprintf(w, "  IMX609 Live Timing    : %s (%d regs)\n", strings.Join(imxParts, " "), len(m.IMXTimingRegs))
		}
	}
	fmt.Fprintf(w, "  Line Period           : %.3f us (%d ticks @ %d Hz)\n", bg.LinePeriodUs, bg.LinePeriodTicks, bg.ClockHz)
	fmt.Fprintf(w, "  Active Rolling Shutter: %.3f ms (1/%.0f s)\n", bg.ActiveReadoutMs, bg.ActiveReadoutInvSec)
	fmt.Fprintf(w, "  Frame Period / FPS    : %.3f ms (%.2f fps)\n", bg.FramePeriodMs, bg.MeasuredFPS)
	fmt.Fprintf(w, "  Idle H-Ticks (空 H)   : %+d ticks (%.1f%%) vs SLVS-EC floor (%d) | %+d ticks (%.1f%%) vs fastest ref (%d)\n",
		bg.IdleHTicksVsSLVSEC, bg.IdleHPctVsSLVSEC, bg.SLVSECMinHTicks,
		bg.IdleHTicksVsFastest, bg.IdleHPctVsFastest, bg.FastestRefHTicks)
	fmt.Fprintf(w, "  Idle V-Blank (空 V)   : %+d lines (%.2f ms, %.1f%% of %d total H-lines; active=%d H)\n",
		bg.IdleVBlankLines, bg.IdleVBlankMs, bg.IdleVBlankPct, bg.TotalVLines, bg.ActivePlusOBLines)
	fmt.Fprintf(w, "  Est. Speedup Headroom : max_RS_speedup=%.1f%% (min_RS=%.3f ms) | est_max_FPS=%.1f fps | link_errs=%d\n",
		bg.EstMaxReadoutSpeedupPct, bg.EstMinReadoutMs, bg.EstMaxFPSHeadroom, rep.LinkErrTotal)
	fmt.Fprintf(w, "  Assessment            : %s\n", bg.BottleneckNote)
}

// PrintDGOState renders a human-readable atomic DGO & stream topology report to w.
func PrintDGOState(w io.Writer, st *DGOStateReport) {
	if w == nil || st == nil {
		return
	}
	fmt.Fprintf(w, "Nikon Z 8 Atomic DGO & Stream Topology Probe (%s)\n", st.CapturedAt)
	fmt.Fprintf(w, "  Readout Topology      : %s\n", st.ReadoutTopology)
	if st.ModeSpec != nil {
		fmt.Fprintf(w, "  Active Mode Spec      : %s (%dx%d, %db, HMAX=%d VMAX=%d, RS=%.3fms)\n",
			st.ModeSpec.Name, st.ModeSpec.ActiveWidth, st.ModeSpec.ActiveHeight,
			st.ModeSpec.BitDepth, st.ModeSpec.HMAXTicks, st.ModeSpec.VMAXLines, st.ModeSpec.ReadoutMs)
	}
	fmt.Fprintf(w, "  Reg 0x0084 Staging    : %s\n", st.Reg0084StageDesc)
	pageNote := fmt.Sprintf("page0_ok=%v", st.IMXPage0OK)
	if st.IMXPage0AllZero {
		pageNote += " [page0 all-zero; fell back to staging]"
	}
	fmt.Fprintf(w, "  Reg 0x0084 Live SPI8  : %s (%s, upper_b2_b7=0x%02x)\n",
		st.Reg0084LiveDesc, pageNote, st.Reg0084UpperBits)
	fmt.Fprintf(w, "  VD / Overrides        : vd_seq=%d ram_vd=%d sz_info=%s spi8_hz=%d spi8_ovr=%d mmio_ovr=%d\n",
		st.VDSeq, st.RAMVDCnt, st.SZInfoPtrHex, st.Spi8Hz, st.ActiveSpi8Overrides, st.ActiveMMIOOverrides)
	fmt.Fprintf(w, "  SENSOR_CTX (mode=%2d)  : HMAX=%d VMAX=%d PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SecTv=(%d,%d) PPC=[0x%x,0x%x,0x%x,0x%x] unity=%v\n",
		st.CTX.ModeID, st.CTX.HMAX, st.CTX.VMAX,
		st.CTX.PriSv.Scale, st.CTX.PriSv.Val, st.CTX.PriTv.Scale, st.CTX.PriTv.Val,
		st.CTX.SecSv.Scale, st.CTX.SecSv.Val, st.CTX.SecTv.Scale, st.CTX.SecTv.Val,
		st.CTX.PPC[0], st.CTX.PPC[1], st.CTX.PPC[2], st.CTX.PPC[3], st.CTX.PPCUnity)
	fmt.Fprintf(w, "  SENSOR_SH  (mode=%2d)  : HMAX=%d VMAX=%d PriSv=(%d,%d) PriTv=(%d,%d) SecSv=(%d,%d) SecTv=(%d,%d) PPC=[0x%x,0x%x,0x%x,0x%x] unity=%v\n",
		st.SH.ModeID, st.SH.HMAX, st.SH.VMAX,
		st.SH.PriSv.Scale, st.SH.PriSv.Val, st.SH.PriTv.Scale, st.SH.PriTv.Val,
		st.SH.SecSv.Scale, st.SH.SecSv.Val, st.SH.SecTv.Scale, st.SH.SecTv.Val,
		st.SH.PPC[0], st.SH.PPC[1], st.SH.PPC[2], st.SH.PPC[3], st.SH.PPCUnity)
	if st.IMXPage0OK && !st.IMXPage0AllZero && len(st.IMXPage0) >= 256 {
		fmt.Fprintf(w, "  IMX609 Key Page0 Regs : 0001=%02x 0002=%02x 0012=%02x 0018=%02x 0043=%02x 0084=%02x 0085=%02x 0086=%02x 0090=%02x\n",
			st.IMXPage0[0x01], st.IMXPage0[0x02], st.IMXPage0[0x12], st.IMXPage0[0x18],
			st.IMXPage0[0x43], st.IMXPage0[0x84], st.IMXPage0[0x85], st.IMXPage0[0x86], st.IMXPage0[0x90])
	}
	if len(st.IMXExtra) > 0 {
		var pairParts []string
		if w0, ok := imxRegPairU16(st.IMXExtra, 0x015b, 0x015c); ok {
			pairParts = append(pairParts, fmt.Sprintf("SLVS_L0_W=%d", w0))
		}
		if w1, ok := imxRegPairU16(st.IMXExtra, 0x0163, 0x0164); ok {
			pairParts = append(pairParts, fmt.Sprintf("SLVS_L1_W=%d", w1))
		}
		if dp, ok := imxRegPairU16(st.IMXExtra, 0x061e, 0x061f); ok {
			pairParts = append(pairParts, fmt.Sprintf("DRAIN_PACE=%d", dp))
		}
		if vm, ok := imxRegPairU16(st.IMXExtra, 0x0b39, 0x0b3a); ok {
			pairParts = append(pairParts, fmt.Sprintf("IMX_VMAX=0x%04x(%d)", vm, vm))
		}
		if len(pairParts) > 0 {
			fmt.Fprintf(w, "  IMX609 Decoded Words  : %s\n", strings.Join(pairParts, " "))
		}
		fmt.Fprintf(w, "  IMX609 Extra Regs (%d):\n", len(st.IMXExtra))
		for _, r := range st.IMXExtra {
			if r.OK {
				fmt.Fprintf(w, "    %s %-14s = %s  # %s\n", r.RegHex, r.Name, r.ValHex, r.Detail)
			} else {
				fmt.Fprintf(w, "    %s %-14s = <READ_ERR>\n", r.RegHex, r.Name)
			}
		}
	}
	fmt.Fprintf(w, "  SC2007 SLVS-EC / SRO / 0x150d Regs (%d, link_err_total=%d):\n", len(st.SC2007Regs), st.LinkErrTotal)
	for _, r := range st.SC2007Regs {
		if r.Faulted {
			fmt.Fprintf(w, "    %s : FAULT (ESR=0x%08x %s)\n", r.AddrHex, r.ESR, r.ESRDesc)
		} else {
			fmt.Fprintf(w, "    %s : %s\n", r.AddrHex, r.ValHex)
		}
	}
}

// TimingProbeOptions configures `nknopen z8 cmos timing-probe`.
type TimingProbeOptions struct {
	Target      string // "hmax", "vmax", "xhs", "xvs"
	DeltasSpec  string // e.g. "-2%,-5%,-8%,-12%,-15%"
	TTLVDs      uint32 // 1..60, default 8
	Frames      uint32 // sample frames per step, default 6
	TimeoutMs   uint32 // measure timeout per step, default 1000
	CaptureMode string // "l1-bayer" or "none"
	RawSlot     uint32
	RawMode     uint32
	ChunkSize   uint32
	AbortOnErr  bool // default true
	OutDir      string
	Progress    io.Writer
}

// TimingProbeStep records one delta step in RunTimingProbe.
type TimingProbeStep struct {
	Index            int                   `json:"index"`
	Delta            TimingDelta           `json:"delta"`
	BaseTicks        uint32                `json:"base_ticks"`
	TargetTicks      uint32                `json:"target_ticks"`
	Clamped          bool                  `json:"clamped"`
	ApplyResp        *TimingApplyResponse  `json:"apply_resp,omitempty"`
	Measure          *TimingReport         `json:"measure,omitempty"`
	Budget           *TimingBudgetAnalysis `json:"budget,omitempty"`
	Integrity        *FrameIntegrityReport `json:"frame_integrity,omitempty"`
	OutFile          string                `json:"out_file,omitempty"`
	LinkErrDelta     uint64                `json:"link_err_delta"`
	LinkErrDetails   []string              `json:"link_err_details,omitempty"`
	FWAutoAborted    bool                  `json:"fw_auto_aborted"`
	ReadoutSpeedupPc float64               `json:"readout_speedup_pct"`
	FPSSpeedupPct    float64               `json:"fps_speedup_pct"`
	Clean            bool                  `json:"clean"`
	Verdict          string                `json:"verdict"`
	Error            string                `json:"error,omitempty"`
	ElapsedMs        int64                 `json:"elapsed_ms"`
}

// TimingProbeReport is persisted to `timing_probe_report.json` after RunTimingProbe.
type TimingProbeReport struct {
	StartedAt          string             `json:"started_at"`
	CompletedAt        string             `json:"completed_at,omitempty"`
	Target             string             `json:"target"`
	ArchitectureNote   string             `json:"architecture_note"`
	DeltasSpec         string             `json:"deltas_spec"`
	TTLVDs             uint32             `json:"ttl_vds"`
	FramesPerStep      uint32             `json:"frames_per_step"`
	CaptureMode        string             `json:"capture_mode"`
	AbortOnErr         bool               `json:"abort_on_err"`
	OutDir             string             `json:"out_dir,omitempty"`
	ReportFile         string             `json:"report_file,omitempty"`
	Baseline           *TimingAuditReport `json:"baseline,omitempty"`
	BaseTicks          uint32             `json:"base_ticks"`
	SafeFloorTicks     uint32             `json:"safe_floor_ticks"`
	Steps              []TimingProbeStep  `json:"steps"`
	AbortedOnError     bool               `json:"aborted_on_error"`
	BestCleanIndex     int                `json:"best_clean_index"`
	FastestReadoutMs   float64            `json:"fastest_readout_ms,omitempty"`
	FastestReadoutInvS float64            `json:"fastest_readout_inv_s,omitempty"`
	MaxCleanSpeedupPct float64            `json:"max_clean_speedup_pct,omitempty"`
	MaxCleanFPS        float64            `json:"max_clean_fps,omitempty"`
	RestoredOK         bool               `json:"restored_ok"`
	RestoredCount      uint32             `json:"restored_count"`
	RestoreError       string             `json:"restore_error,omitempty"`
	ProbeError         string             `json:"probe_error,omitempty"`
}

// RunTimingProbe executes a step-by-step live readout acceleration sweep using
// CMD_TIMING_APPLY_TTL (17) with strict sanity clamps, SLVS-EC link error checks,
// optional Bayer row-integrity verification, abort-on-error, and guaranteed defer restore.
func (c *ProbeClient) RunTimingProbe(ctx context.Context, opts TimingProbeOptions) (report *TimingProbeReport, retErr error) {
	target := strings.ToLower(strings.TrimSpace(opts.Target))
	switch target {
	case "hmax", "vmax", "xhs", "xvs":
	default:
		return nil, fmt.Errorf("invalid --target %q (want hmax|vmax|xhs|xvs)", opts.Target)
	}
	deltas, err := ParseTimingDeltas(opts.DeltasSpec)
	if err != nil {
		return nil, err
	}
	cmode := strings.ToLower(strings.TrimSpace(opts.CaptureMode))
	if cmode == "" {
		cmode = "none"
	}
	switch cmode {
	case "l1-bayer", "none":
	default:
		return nil, fmt.Errorf("invalid --capture-mode %q (want l1-bayer|none)", opts.CaptureMode)
	}
	rawSlot := opts.RawSlot
	if rawSlot == 0 {
		rawSlot = DefaultRawPullSlot
	}
	if cmode == "l1-bayer" {
		if err := ValidateRawBufSlot(rawSlot); err != nil {
			return nil, fmt.Errorf("l1-bayer slot: %w", err)
		}
	}
	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = DefaultRawPullChunk
	}
	ttl := opts.TTLVDs
	if ttl == 0 {
		ttl = NKNProbeTApplyDefaultTTL
	}
	if ttl > NKNProbeTApplyMaxTTL {
		return nil, fmt.Errorf("--ttl-vds %d exceeds firmware hard maximum %d", ttl, NKNProbeTApplyMaxTTL)
	}
	frames := opts.Frames
	if frames == 0 {
		frames = 6
	}
	timeoutMs := opts.TimeoutMs
	if timeoutMs == 0 {
		timeoutMs = 1000
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("create out-dir %s: %w", opts.OutDir, err)
		}
	}

	report = &TimingProbeReport{
		StartedAt:        time.Now().UTC().Format(time.RFC3339),
		Target:           target,
		ArchitectureNote: "Z 8 IMX609 runs in external-sync (slave) mode driven by SC2007 TG (72 MHz, ch 0x0001 @ 0x15083000/004/00C + trig 0x15083020)",
		DeltasSpec:       opts.DeltasSpec,
		TTLVDs:           ttl,
		FramesPerStep:    frames,
		CaptureMode:      cmode,
		AbortOnErr:       opts.AbortOnErr,
		OutDir:           opts.OutDir,
		BestCleanIndex:   -1,
	}

	// Defer #1 (runs LAST): write timing_probe_report.json.
	defer func() {
		report.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		if retErr != nil && report.ProbeError == "" {
			report.ProbeError = retErr.Error()
		}
		if opts.OutDir != "" {
			repPath := filepath.Join(opts.OutDir, "timing_probe_report.json")
			report.ReportFile = repPath
			if raw, merr := json.MarshalIndent(report, "", "  "); merr == nil {
				_ = os.WriteFile(repPath, append(raw, '\n'), 0o644)
			}
		}
	}()

	// Defer #2 (runs FIRST): always restore all active MMIO + SPI8 timing overrides!
	wroteAny := false
	defer func() {
		if !wroteAny {
			report.RestoredOK = true
			return
		}
		if opts.Progress != nil {
			fmt.Fprintln(opts.Progress, "[timing-probe] Restoring all temporary TG MMIO & IMX609 SPI8 timing overrides...")
		}
		cnt, rerr := c.Spi8Restore(NKNProbeRestoreAll)
		if rerr != nil {
			report.RestoredOK = false
			report.RestoreError = rerr.Error()
			if retErr == nil {
				retErr = fmt.Errorf("timing-probe restore failed: %w", rerr)
			} else {
				retErr = fmt.Errorf("%w (AND restore failed: %v)", retErr, rerr)
			}
			return
		}
		report.RestoredOK = true
		report.RestoredCount = cnt
	}()

	// 1. Capture baseline timing audit & optional baseline Bayer frame.
	baseAudit, err := c.RunTimingAudit(frames, timeoutMs)
	if err != nil {
		return report, fmt.Errorf("baseline timing-audit failed: %w", err)
	}
	report.Baseline = baseAudit
	prevErrMap := ExtractSLVSECErrorMap(baseAudit.Measure.LinkErrRegs)

	var baseHdr *RawBufHeader
	maxValidADU := uint16(16383)
	if cmode == "l1-bayer" {
		var rawRes *RawPullResult
		berr := c.withMaint(func() error {
			var perr error
			rawRes, perr = PullRawBuffer(c.sess, c.b, RawPullOptions{
				Slot:      rawSlot,
				Mode:      opts.RawMode,
				ChunkSize: chunkSize,
			})
			return perr
		})
		if berr != nil {
			return report, fmt.Errorf("baseline l1-bayer capture failed: %w", berr)
		}
		hcp := rawRes.Header
		baseHdr = &hcp
		if rawRes.Stats != nil {
			switch {
			case rawRes.Stats.Max <= 4095:
				maxValidADU = 4095
			case rawRes.Stats.Max <= 16383:
				maxValidADU = 16383
			default:
				maxValidADU = 0
			}
		}
		if opts.OutDir != "" {
			_ = os.WriteFile(filepath.Join(opts.OutDir, "step00_baseline.raw"), rawRes.Data, 0o644)
		}
	}

	// 2. Determine baseline tick count and hard physical safety floor.
	isH := target == "hmax" || target == "xhs"
	var baseTicks, safeFloor, maxCeil uint32
	if isH {
		baseTicks = baseAudit.LiveTGHMAX
		if baseTicks == 0 {
			baseTicks = uint32(baseAudit.Measure.CtxHMAX)
		}
		if baseTicks == 0 && baseAudit.ModeSpec != nil {
			baseTicks = baseAudit.ModeSpec.HMAXTicks
		}
		safeFloor = IMX609MinSafeHMAXTicks
		if half := baseTicks / 2; half > safeFloor {
			safeFloor = half
		}
		maxCeil = 0xFFFF
	} else {
		baseTicks = baseAudit.LiveTGVMAX
		if baseTicks == 0 {
			baseTicks = uint32(baseAudit.Measure.CtxVMAX)
		}
		if baseTicks == 0 && baseAudit.ModeSpec != nil {
			baseTicks = baseAudit.ModeSpec.VMAXLines
		}
		safeFloor = 100
		if baseAudit.ModeSpec != nil && baseAudit.ModeSpec.ActiveHLines > 0 {
			minV := baseAudit.ModeSpec.ActiveHLines + 16
			if minV > safeFloor {
				safeFloor = minV
			}
		}
		if half := baseTicks / 2; half > safeFloor {
			safeFloor = half
		}
		maxCeil = 0xFFFF
	}
	if baseTicks == 0 {
		return report, fmt.Errorf("could not determine baseline %s tick count (0 from TG, CTX, and mode table)", target)
	}
	report.BaseTicks = baseTicks
	report.SafeFloorTicks = safeFloor

	baseReadoutMs := baseAudit.Budget.ActiveReadoutMs
	baseFPS := baseAudit.Budget.MeasuredFPS
	report.FastestReadoutMs = baseReadoutMs
	if baseReadoutMs > 0 {
		report.FastestReadoutInvS = 1000.0 / baseReadoutMs
	}
	report.MaxCleanFPS = baseFPS

	// 3. Sweep each timing delta step cleanly.
	for i, d := range deltas {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		t0 := time.Now()
		targetTicks, clamped, derr := ApplyTimingDelta(baseTicks, d, safeFloor, maxCeil)
		step := TimingProbeStep{
			Index:       i + 1,
			Delta:       d,
			BaseTicks:   baseTicks,
			TargetTicks: targetTicks,
			Clamped:     clamped,
		}
		if derr != nil {
			step.Verdict = "INVALID_DELTA"
			step.Error = derr.Error()
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			continue
		}

		reqFlags := NKNPrbFlagTGTrig
		if opts.AbortOnErr {
			reqFlags |= NKNPrbFlagAbortOnErr
		}
		req := TimingApplyRequest{
			TTLVDs:     ttl,
			FallbackMs: 5000,
			Flags:      reqFlags,
		}
		if isH {
			hm1 := targetTicks - 1
			packed := (hm1 << 16) | (hm1 & 0xFFFF)
			req.MMIO = []TimingApplyMMIOReq{
				{Addr: SC2007TGCh1HMAXAddr, Val: packed, Mask: 0xFFFFFFFF},
				{Addr: SC2007TGCh1AltHAddr, Val: hm1 << 16, Mask: 0xFFFF0000},
			}
		} else {
			req.MMIO = []TimingApplyMMIOReq{
				{Addr: SC2007TGCh1VMAXAddr, Val: targetTicks - 1, Mask: 0xFFFFFFFF},
			}
			if target == "vmax" {
				req.Flags |= NKNPrbFlagVDSync
				req.Spi8 = []TimingApplySpi8Req{
					{Reg: 0x0B39, Val: uint8(targetTicks & 0xFF), Mask: 0xFF},
					{Reg: 0x0B3A, Val: uint8((targetTicks >> 8) & 0xFF), Mask: 0xFF},
				}
			}
		}

		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, "[timing-probe] [%d/%d] target=%s delta=%s: %d -> %d ticks (clamped=%v, ttl=%d)...\n",
				i+1, len(deltas), target, d.Raw, baseTicks, targetTicks, clamped, ttl)
		}

		wroteAny = true
		applyResp, aerr := c.ApplyTimingTTL(req)
		if aerr != nil {
			var pse *ProbeStatusError
			if errors.As(aerr, &pse) && pse.Status == NKNPrbErrFault {
				step.Verdict = "FAULT"
			} else {
				step.Verdict = "APPLY_ERR"
			}
			step.Error = aerr.Error()
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			_, _ = c.Spi8Restore(NKNProbeRestoreAll)
			if opts.AbortOnErr {
				report.AbortedOnError = true
				break
			}
			continue
		}
		step.ApplyResp = applyResp
		step.FWAutoAborted = applyResp.ErrAbortFlag

		meas, merr := c.MeasureTiming(frames, timeoutMs)
		if merr != nil {
			step.Verdict = "MEASURE_ERR"
			step.Error = merr.Error()
			step.ElapsedMs = time.Since(t0).Milliseconds()
			report.Steps = append(report.Steps, step)
			_, _ = c.Spi8Restore(NKNProbeRestoreAll)
			if opts.AbortOnErr {
				report.AbortedOnError = true
				break
			}
			continue
		}
		step.Measure = meas

		curErr := ExtractSLVSECErrorMap(meas.LinkErrRegs)
		step.LinkErrDelta, step.LinkErrDetails = ComputeSLVSECErrorDelta(prevErrMap, curErr)
		prevErrMap = curErr

		effH, effV := targetTicks, baseAudit.Budget.TotalVLines
		if !isH {
			effH = baseAudit.Budget.LinePeriodTicks
			effV = targetTicks
		}
		step.Budget = ComputeTimingBudget(baseAudit.ModeSpec, effH, effV,
			float64(meas.VDPeriodAvgUs), float64(meas.SOFToEOFAvgUs), float64(meas.VBlankAvgUs))

		frameClean := true
		if cmode == "l1-bayer" {
			var rawRes *RawPullResult
			cerr := c.withMaint(func() error {
				var perr error
				rawRes, perr = PullRawBuffer(c.sess, c.b, RawPullOptions{
					Slot:      rawSlot,
					Mode:      opts.RawMode,
					ChunkSize: chunkSize,
				})
				return perr
			})
			if cerr != nil {
				frameClean = false
				step.Error = cerr.Error()
			} else {
				if rawRes.Header.Format != 5 && uint64(rawRes.Header.Pitch) >= uint64(rawRes.Header.Width)*2 {
					step.Integrity = AnalyzeFrameIntegrity(rawRes.Data, rawRes.Header, baseHdr, maxValidADU)
					frameClean = step.Integrity.Clean
				}
				if opts.OutDir != "" {
					p := filepath.Join(opts.OutDir, fmt.Sprintf("step%02d_%s_%d.raw", i+1, target, targetTicks))
					_ = os.WriteFile(p, rawRes.Data, 0o644)
					step.OutFile = p
				}
			}
		}

		// Explicitly restore overrides between steps so next step starts cleanly.
		_, _ = c.Spi8Restore(NKNProbeRestoreAll)

		if baseReadoutMs > 0 && step.Budget.ActiveReadoutMs > 0 {
			step.ReadoutSpeedupPc = 100.0 * (baseReadoutMs - step.Budget.ActiveReadoutMs) / baseReadoutMs
		}
		if baseFPS > 0 && step.Budget.MeasuredFPS > 0 {
			step.FPSSpeedupPct = 100.0 * (step.Budget.MeasuredFPS - baseFPS) / baseFPS
		}

		switch {
		case step.FWAutoAborted || step.LinkErrDelta > 0:
			step.Clean = false
			step.Verdict = "LINK_ERR"
		case !frameClean:
			step.Clean = false
			step.Verdict = "FRAME_CORRUPT"
		case step.ReadoutSpeedupPc > 0.5 || step.FPSSpeedupPct > 0.5:
			step.Clean = true
			step.Verdict = "CLEAN_SPEEDUP"
		default:
			step.Clean = true
			step.Verdict = "CLEAN_NO_CHANGE"
		}

		if step.Clean {
			if step.Budget.ActiveReadoutMs > 0 && (report.BestCleanIndex < 0 || step.Budget.ActiveReadoutMs < report.FastestReadoutMs) {
				report.BestCleanIndex = step.Index
				report.FastestReadoutMs = step.Budget.ActiveReadoutMs
				report.FastestReadoutInvS = 1000.0 / step.Budget.ActiveReadoutMs
				report.MaxCleanSpeedupPct = step.ReadoutSpeedupPc
			}
			if step.Budget.MeasuredFPS > report.MaxCleanFPS {
				report.MaxCleanFPS = step.Budget.MeasuredFPS
				if report.BestCleanIndex < 0 {
					report.BestCleanIndex = step.Index
				}
			}
		}

		step.ElapsedMs = time.Since(t0).Milliseconds()
		report.Steps = append(report.Steps, step)

		if !step.Clean && opts.AbortOnErr {
			report.AbortedOnError = true
			if opts.Progress != nil {
				fmt.Fprintf(opts.Progress, "[timing-probe] ABORT on step %d (%s): link_err_delta=%d fw_abort=%v frame_clean=%v\n",
					step.Index, step.Verdict, step.LinkErrDelta, step.FWAutoAborted, frameClean)
			}
			break
		}
	}

	return report, nil
}
