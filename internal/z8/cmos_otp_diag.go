// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Per-body IMX609AQJ OTP ADC linearization calibration dump (`cmos otp-dump`)
// and live read-only CMOS/TG/Thermal telemetry + safe opt-in expert register
// controls (`cmos diag`) for Nikon Z 8 (v3.12 / EXPEED 7 SC2007).
//
// Hard safety invariants:
//   - NEVER writes IMX609 0x0000 (STANDBY) or 0x0014..0x0017 (PLL/CHIP_ID).
//   - Expert writes (`--calib-reg` 0x1300[2:0], `--post-adc-gain` 0x1400[0])
//     strictly require explicit `--i-understand` opt-in and support `--restore`.
//   - Zero 0xF001 maintenance calls on native PTP 0x94F0/0x94F1.
package z8

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

const (
	// Verified Z 8 v3.12 IMX609 OTP ADC calibration pages (3 x 256 B = 768 B).
	IMX609OTPPageRefStart uint16 = 0x1400 // Unity reference template + 0x1400 post-ADC gain switch
	IMX609OTPPageTopStart uint16 = 0x1600 // Top-half factory per-body OTP ADC linearization table
	IMX609OTPPageBotStart uint16 = 0x9600 // Bottom-half factory per-body OTP ADC linearization table
	IMX609OTPPageBytes    uint32 = 0x0100 // 256 B per page

	IMX609OTPOffsetBias  int32   = 0x20000 // Signed 24-bit offset zero-point (131,072)
	IMX609OTPGainQ15Unit float64 = 32768.0 // Q15 unity gain (0x8000 = 1.00000x)

	// Verified Z 8 v3.12 live sensor CTX & SC2007 TG shadow VAs (silicon-verified #1006).
	Z8SensorCTXBaseVA  uint64 = 0x0A029BDCE8 // +0x00 mode(u32), +0xEA VMAX(u16), +0xF6 HMAX(u16)
	Z8SensorCTXReadLen uint32 = 0x100
	Z8TGShadowBaseVA   uint64 = 0x0A0496F980 // Ch0 +0x00, Ch1 +0x2C (0xF9AC), Ch3 +0x84 (0xFA04)
	Z8TGShadowReadLen  uint32 = 0xA0         // Covers Ch0..Ch3 (+0x84 + 0x18 = 0x9C <= 0xA0)
	Z8TGClockHz        float64 = 72000000.0  // 72.0 MHz SC2007 TG pixel/line clock

	CMOSOTPSchemaV1  = "nknopen.imx609.otp_adc_cal.v1"
	CMOSDiagSchemaV1 = "nknopen.imx609.cmos_diag.v1"
)

// Active 24-bit offset indices inside each OTP block (slots 5 and 6 are zero-padded on Z 8).
var imx609OTPActiveOffsetSlots = [9]int{0, 1, 2, 3, 4, 7, 8, 9, 10}

// Block start offsets inside each 256 B OTP page (0x1600 / 0x9600).
var imx609OTPBlockBases = [2]int{0x13, 0x52}

// CMOSOTPADCBlock holds one decoded IMX609 OTP ADC calibration block (9 active offsets + 6 Q15 gains).
type CMOSOTPADCBlock struct {
	BlockIndex  int        `json:"block_index"`
	BaseOffset  string     `json:"base_offset"`
	OffsetSlots [9]int     `json:"offset_slots"`
	OffsetsRaw  [9]uint32  `json:"offsets_raw_u24"`
	Offsets     [9]int32   `json:"offsets_signed"`
	GainsRawQ15 [6]uint16  `json:"gains_raw_q15"`
	GainsFloat  [6]float64 `json:"gains_float"`
}

// CMOSOTPTailTrim captures the per-half trim words at +0x98..+0x9D in pages 0x16xx/0x96xx.
type CMOSOTPTailTrim struct {
	Word98     uint16  `json:"word_0x98"`
	Word98Norm float64 `json:"word_0x98_q14"`
	Word9A     uint16  `json:"word_0x9a"`
	Word9C     uint16  `json:"word_0x9c"`
	RawHex     string  `json:"tail_0x90_0x9f_hex"`
}

// CMOSOTPPage holds one decoded 256-byte IMX609 OTP ADC calibration page (0x16xx or 0x96xx).
type CMOSOTPPage struct {
	BaseRegHex string             `json:"base_reg_hex"`
	CtrlByte   uint8              `json:"ctrl_byte"`
	CtrlHex    string             `json:"ctrl_hex"`
	Blocks     [2]CMOSOTPADCBlock `json:"blocks"`
	Tail       CMOSOTPTailTrim    `json:"tail"`
	RawHex     string             `json:"raw_hex"`
}

// CMOSOTPSummary captures Top-vs-Bottom Q15 gain trim ratios (~1.016x) and offset splits (~+2000)
// ready for downstream JDD / NijiN.LiteBurstSuite flat-field / mid-frame seam compensation.
type CMOSOTPSummary struct {
	TopVsBotDiffBytes int        `json:"top_vs_bot_diff_bytes"`
	Block0GainRatio   [6]float64 `json:"block0_top_bot_gain_ratio"`
	Block1GainRatio   [6]float64 `json:"block1_top_bot_gain_ratio"`
	MeanGainRatio     float64    `json:"mean_top_bot_gain_ratio"`
	Block0OffsetSplit [9]int32   `json:"block0_top_minus_bot_offset"`
	Block1OffsetSplit [9]int32   `json:"block1_top_minus_bot_offset"`
	MeanOffsetSplit   float64    `json:"mean_top_minus_bot_offset"`
	TailTrim98Ratio   float64    `json:"tail_0x98_top_bot_ratio"`
}

// CMOSOTPCalibration is the complete per-body IMX609 768 B OTP ADC calibration JSON sidecar.
type CMOSOTPCalibration struct {
	Schema        string         `json:"schema"`
	CapturedAt    string         `json:"captured_at"`
	Sensor        string         `json:"sensor"`
	TotalBytes    int            `json:"total_bytes"`
	TempAvailable bool           `json:"cmos_temp_available"`
	CMOSTempC     float64        `json:"cmos_temp_c,omitempty"`
	Ref1400Ctrl   string         `json:"r1400_hex"`
	Ref1400Hex    string         `json:"p1400_hex"`
	Top1600       CMOSOTPPage    `json:"top_0x1600"`
	Bot9600       CMOSOTPPage    `json:"bot_0x9600"`
	Summary       CMOSOTPSummary `json:"summary"`
}

func roundFloat(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(v*p) / p
}

// DecodeCMOSOTPPage decodes one 256-byte IMX609 OTP page (0x1600 or 0x9600).
func DecodeCMOSOTPPage(baseReg uint16, page []byte) (CMOSOTPPage, error) {
	if len(page) != int(IMX609OTPPageBytes) {
		return CMOSOTPPage{}, fmt.Errorf("IMX609 OTP page 0x%04x length %d != %d", baseReg, len(page), IMX609OTPPageBytes)
	}
	out := CMOSOTPPage{
		BaseRegHex: fmt.Sprintf("0x%04x", baseReg),
		CtrlByte:   page[0],
		CtrlHex:    fmt.Sprintf("0x%02x", page[0]),
		RawHex:     hex.EncodeToString(page),
	}
	for bIdx, base := range imx609OTPBlockBases {
		blk := CMOSOTPADCBlock{
			BlockIndex:  bIdx,
			BaseOffset:  fmt.Sprintf("0x%02x", base),
			OffsetSlots: imx609OTPActiveOffsetSlots,
		}
		for i, slot := range imx609OTPActiveOffsetSlots {
			off := base + slot*3
			u24 := uint32(page[off]) | (uint32(page[off+1]) << 8) | (uint32(page[off+2]) << 16)
			blk.OffsetsRaw[i] = u24
			blk.Offsets[i] = int32(u24) - IMX609OTPOffsetBias
		}
		gBase := base + 0x2A // +0x3D for block 0, +0x7C for block 1
		for gi := 0; gi < 6; gi++ {
			off := gBase + gi*3
			q15 := uint16(page[off]) | (uint16(page[off+1]) << 8)
			blk.GainsRawQ15[gi] = q15
			blk.GainsFloat[gi] = roundFloat(float64(q15)/IMX609OTPGainQ15Unit, 6)
		}
		out.Blocks[bIdx] = blk
	}
	w98 := binary.LittleEndian.Uint16(page[0x98:0x9A])
	w9A := binary.LittleEndian.Uint16(page[0x9A:0x9C])
	w9C := binary.LittleEndian.Uint16(page[0x9C:0x9E])
	out.Tail = CMOSOTPTailTrim{
		Word98:     w98,
		Word98Norm: roundFloat(float64(w98)/16384.0, 6),
		Word9A:     w9A,
		Word9C:     w9C,
		RawHex:     hex.EncodeToString(page[0x90:0xA0]),
	}
	return out, nil
}

// DecodeCMOSOTPCalibration decodes the full 768 B (0x14xx + 0x16xx + 0x96xx) per-body OTP table.
func DecodeCMOSOTPCalibration(p1400, p1600, p9600 []byte, cmosTempC float64, tempValid bool) (*CMOSOTPCalibration, error) {
	if len(p1400) != int(IMX609OTPPageBytes) {
		return nil, fmt.Errorf("IMX609 page 0x1400 length %d != %d", len(p1400), IMX609OTPPageBytes)
	}
	top, err := DecodeCMOSOTPPage(IMX609OTPPageTopStart, p1600)
	if err != nil {
		return nil, err
	}
	bot, err := DecodeCMOSOTPPage(IMX609OTPPageBotStart, p9600)
	if err != nil {
		return nil, err
	}
	diffs := 0
	for i := 0; i < int(IMX609OTPPageBytes); i++ {
		if p1600[i] != p9600[i] {
			diffs++
		}
	}
	sum := CMOSOTPSummary{
		TopVsBotDiffBytes: diffs,
	}
	var gainRatioAcc float64
	var gainRatioCnt int
	for gi := 0; gi < 6; gi++ {
		if bot.Blocks[0].GainsRawQ15[gi] > 0 {
			r := float64(top.Blocks[0].GainsRawQ15[gi]) / float64(bot.Blocks[0].GainsRawQ15[gi])
			sum.Block0GainRatio[gi] = roundFloat(r, 6)
			gainRatioAcc += r
			gainRatioCnt++
		}
		if bot.Blocks[1].GainsRawQ15[gi] > 0 {
			r := float64(top.Blocks[1].GainsRawQ15[gi]) / float64(bot.Blocks[1].GainsRawQ15[gi])
			sum.Block1GainRatio[gi] = roundFloat(r, 6)
			gainRatioAcc += r
			gainRatioCnt++
		}
	}
	if gainRatioCnt > 0 {
		sum.MeanGainRatio = roundFloat(gainRatioAcc/float64(gainRatioCnt), 6)
	}

	var offSplitAcc float64
	for oi := 0; oi < 9; oi++ {
		d0 := top.Blocks[0].Offsets[oi] - bot.Blocks[0].Offsets[oi]
		d1 := top.Blocks[1].Offsets[oi] - bot.Blocks[1].Offsets[oi]
		sum.Block0OffsetSplit[oi] = d0
		sum.Block1OffsetSplit[oi] = d1
		offSplitAcc += float64(d0 + d1)
	}
	sum.MeanOffsetSplit = roundFloat(offSplitAcc/18.0, 2)
	if bot.Tail.Word98 > 0 {
		sum.TailTrim98Ratio = roundFloat(float64(top.Tail.Word98)/float64(bot.Tail.Word98), 6)
	}

	cal := &CMOSOTPCalibration{
		Schema:        CMOSOTPSchemaV1,
		CapturedAt:    time.Now().UTC().Format(time.RFC3339),
		Sensor:        "IMX609AQJ",
		TotalBytes:    len(p1400) + len(p1600) + len(p9600),
		TempAvailable: tempValid,
		Ref1400Ctrl:   fmt.Sprintf("0x%02x", p1400[0]),
		Ref1400Hex:    hex.EncodeToString(p1400),
		Top1600:       top,
		Bot9600:       bot,
		Summary:       sum,
	}
	if tempValid {
		cal.CMOSTempC = roundFloat(cmosTempC, 2)
	}
	return cal, nil
}

func readCMOSTempBestEffort(c *ProbeClient) (float64, bool) {
	mr, err := c.NativeMemReadEx(Z8ThermalRawBaseVA, 0x08, NKNMemFlagDCacheClnInv)
	if err != nil || mr == nil || mr.Faulted || len(mr.Data) < 4 {
		return 0, false
	}
	raw := int16(binary.LittleEndian.Uint16(mr.Data[0x02:0x04]))
	return float64(raw) / 16.0, true
}

func spi8ReadPageBytes(c *ProbeClient, base uint16) ([]byte, error) {
	rep, err := c.Spi8DumpRange(base, IMX609OTPPageBytes)
	if err == nil && rep != nil && len(rep.Entries) == int(IMX609OTPPageBytes) {
		out := make([]byte, IMX609OTPPageBytes)
		for i, e := range rep.Entries {
			out[i] = e.Val
		}
		return out, nil
	}
	// Fallback to CMD_SPI8_READ if CMD 14 is unavailable.
	return c.Spi8Read(base, IMX609OTPPageBytes)
}

// DumpCMOSOTP reads the live IMX609 0x14xx/0x16xx/0x96xx (768 B) OTP ADC calibration
// tables plus live CMOS die temperature and returns a decoded JSON-ready calibration struct.
func (c *ProbeClient) DumpCMOSOTP() (*CMOSOTPCalibration, error) {
	p14, err := spi8ReadPageBytes(c, IMX609OTPPageRefStart)
	if err != nil {
		return nil, fmt.Errorf("read IMX609 page 0x1400: %w", err)
	}
	p16, err := spi8ReadPageBytes(c, IMX609OTPPageTopStart)
	if err != nil {
		return nil, fmt.Errorf("read IMX609 page 0x1600: %w", err)
	}
	p96, err := spi8ReadPageBytes(c, IMX609OTPPageBotStart)
	if err != nil {
		return nil, fmt.Errorf("read IMX609 page 0x9600: %w", err)
	}
	tempC, tempOK := readCMOSTempBestEffort(c)
	return DecodeCMOSOTPCalibration(p14, p16, p96, tempC, tempOK)
}

// PrintCMOSOTPCalibration writes a compact human-readable summary of a CMOSOTPCalibration.
func PrintCMOSOTPCalibration(w io.Writer, cal *CMOSOTPCalibration) {
	if cal == nil {
		return
	}
	tempStr := "n/a"
	if cal.TempAvailable {
		tempStr = fmt.Sprintf("%.2f C", cal.CMOSTempC)
	}
	fmt.Fprintf(w, "IMX609 Per-Body OTP ADC Linearization (%d B, temp=%s)\n", cal.TotalBytes, tempStr)
	fmt.Fprintf(w, "  Ctrl Bytes      : 0x1400=%s  0x1600(Top)=%s  0x9600(Bot)=%s  (Top!=Bot: %d/256 B)\n",
		cal.Ref1400Ctrl, cal.Top1600.CtrlHex, cal.Bot9600.CtrlHex, cal.Summary.TopVsBotDiffBytes)
	fmt.Fprintf(w, "  Mean Gain Ratio : %.5fx (Top/Bot Q15)  |  Tail 0x98 Ratio: %.5fx\n",
		cal.Summary.MeanGainRatio, cal.Summary.TailTrim98Ratio)
	fmt.Fprintf(w, "  Mean Off Split  : %+.1f ADU (Top - Bot, 24-bit rel 0x20000)\n",
		cal.Summary.MeanOffsetSplit)
	fmt.Fprintf(w, "  Block 0 Gains   : Top=%v\n", cal.Top1600.Blocks[0].GainsFloat)
	fmt.Fprintf(w, "                    Bot=%v\n", cal.Bot9600.Blocks[0].GainsFloat)
	fmt.Fprintf(w, "                    Ratio=%v\n", cal.Summary.Block0GainRatio)
	fmt.Fprintf(w, "  Block 0 Offsets : Top=%v\n", cal.Top1600.Blocks[0].Offsets)
	fmt.Fprintf(w, "                    Bot=%v\n", cal.Bot9600.Blocks[0].Offsets)
	fmt.Fprintf(w, "                    Split=%v\n", cal.Summary.Block0OffsetSplit)
}

// ============================================================================
// Live Read-Only CMOS Diagnostics (`nknopen z8 cmos diag`) & Safe Expert Controls
// ============================================================================

// CMOSDiagRegEntry holds one decoded IMX609 diagnostic register readback.
type CMOSDiagRegEntry struct {
	Reg    uint16 `json:"reg"`
	RegHex string `json:"reg_hex"`
	Name   string `json:"name"`
	Val    uint8  `json:"val"`
	ValHex string `json:"val_hex"`
	Detail string `json:"detail"`
}

// CMOSDiagTGShadowCh holds one SC2007 TG shadow channel record (Ch0/Ch1/Ch3).
type CMOSDiagTGShadowCh struct {
	Channel string  `json:"channel"`
	BaseVA  string  `json:"base_va"`
	HMAXM1  uint16  `json:"hmax_m1"`
	HMAX    uint32  `json:"hmax"`
	VMAXM1  uint32  `json:"vmax_m1"`
	VMAX    uint32  `json:"vmax"`
	CalcFPS float64 `json:"calc_fps,omitempty"`
}

// CMOSDiagReport summarizes live IMX609 + CTX + TG shadow + CMOS thermal telemetry.
type CMOSDiagReport struct {
	Schema          string               `json:"schema"`
	CapturedAt      string               `json:"captured_at"`
	Reg1300Calib    uint8                `json:"reg_0x1300_calib_bits"`
	Reg1400PostGain uint8                `json:"reg_0x1400_post_adc_gain"`
	Reg0166SlvsL1   uint8                `json:"reg_0x0166_slvs_l1_misc"`
	Reg0084FDGSel   uint8                `json:"reg_0x0084_fdg_sel"`
	Reg0001ModeID   uint8                `json:"reg_0x0001_mode_id"`
	Registers       []CMOSDiagRegEntry   `json:"registers"`
	CTXValid        bool                 `json:"ctx_valid"`
	CTXModeID       uint32               `json:"ctx_mode_id"`
	CTXHMAX         uint16               `json:"ctx_hmax"`
	CTXVMAX         uint16               `json:"ctx_vmax"`
	CTXCalcFPS      float64              `json:"ctx_calc_fps,omitempty"`
	TGShadowValid   bool                 `json:"tg_shadow_valid"`
	TGShadows       []CMOSDiagTGShadowCh `json:"tg_shadows,omitempty"`
	TempAvailable   bool                 `json:"cmos_temp_available"`
	CMOSTempC       float64              `json:"cmos_temp_c,omitempty"`
	ExpertActions   []string             `json:"expert_actions,omitempty"`
}

// CMOSDiagExpertOptions gates opt-in expert register writes in `nknopen z8 cmos diag`.
type CMOSDiagExpertOptions struct {
	CalibReg    *uint8 // IMX609 0x1300[2:0] (0..7; stock 0x05)
	PostADCGain *uint8 // IMX609 0x1400[0]   (0..1; stock 0x00, 1=6.52x)
	Restore     bool   // Restore 0x1300 & 0x1400 SPI8 overrides back to stock
	IUnderstand bool   // Mandatory explicit safety acknowledgement for any write
	TTLVDs      uint32 // Optional VD TTL auto-restore (0 = persistent until restore)
}

// CheckCMOSDiagWriteSafe unconditionally blocks dangerous IMX609 registers (0x0000 STANDBY,
// 0x0014..0x0017 PLL/CHIP_ID, 0x0001 MODE_ID, etc.) and restricts cmos diag writes strictly
// to the silicon-verified 0x1300 and 0x1400 controls.
func CheckCMOSDiagWriteSafe(reg uint16) error {
	if reg == 0x0000 {
		return fmt.Errorf("REFUSED: IMX609 0x0000 (STANDBY) is unconditionally forbidden")
	}
	if reg >= 0x0014 && reg <= 0x0017 {
		return fmt.Errorf("REFUSED: IMX609 0x%04x (PLL/CHIP_ID 0x0014..0x0017) is unconditionally forbidden", reg)
	}
	if reg != 0x1300 && reg != 0x1400 {
		return fmt.Errorf("REFUSED: cmos diag expert write only permits 0x1300 or 0x1400 (got 0x%04x)", reg)
	}
	return nil
}

// DecodeTGShadowBlock decodes the 0xA0-byte SC2007 TG shadow block at 0x0A0496F980.
func DecodeTGShadowBlock(raw []byte) ([]CMOSDiagTGShadowCh, error) {
	if len(raw) < int(Z8TGShadowReadLen) {
		return nil, fmt.Errorf("TG shadow block too short: %d < %d", len(raw), Z8TGShadowReadLen)
	}
	specs := []struct {
		name string
		off  int
	}{
		{"Ch0", 0x00},
		{"Ch1", 0x2C},
		{"Ch3", 0x84},
	}
	out := make([]CMOSDiagTGShadowCh, 0, len(specs))
	for _, s := range specs {
		hmaxM1 := binary.LittleEndian.Uint16(raw[s.off : s.off+2])
		vmaxM1 := binary.LittleEndian.Uint32(raw[s.off+0x14 : s.off+0x18])
		hmax := uint32(hmaxM1) + 1
		vmax := vmaxM1 + 1
		var fps float64
		if hmaxM1 > 0 && hmaxM1 < 0xFFFF && vmaxM1 > 0 && vmaxM1 < 0x100000 {
			fps = roundFloat(Z8TGClockHz/(float64(hmax)*float64(vmax)), 3)
		}
		out = append(out, CMOSDiagTGShadowCh{
			Channel: s.name,
			BaseVA:  fmt.Sprintf("0x%012x", Z8TGShadowBaseVA+uint64(s.off)),
			HMAXM1:  hmaxM1,
			HMAX:    hmax,
			VMAXM1:  vmaxM1,
			VMAX:    vmax,
			CalcFPS: fps,
		})
	}
	return out, nil
}

// ValidateCMOSDiagExpertOptions checks safety gates before touching any camera register.
func ValidateCMOSDiagExpertOptions(opts CMOSDiagExpertOptions) error {
	wantWrite := opts.CalibReg != nil || opts.PostADCGain != nil
	if wantWrite && !opts.IUnderstand {
		return fmt.Errorf("expert register writes (--calib-reg / --post-adc-gain) require explicit --i-understand flag")
	}
	if opts.CalibReg != nil {
		if err := CheckCMOSDiagWriteSafe(0x1300); err != nil {
			return err
		}
		if *opts.CalibReg > 0x07 {
			return fmt.Errorf("--calib-reg 0x%02x out of range: IMX609 0x1300[2:0] accepts 0x00..0x07 (stock 0x05)", *opts.CalibReg)
		}
	}
	if opts.PostADCGain != nil {
		if err := CheckCMOSDiagWriteSafe(0x1400); err != nil {
			return err
		}
		if *opts.PostADCGain > 0x01 {
			return fmt.Errorf("--post-adc-gain 0x%02x out of range: IMX609 0x1400[0] accepts 0x00 (1.0x) or 0x01 (6.52x)", *opts.PostADCGain)
		}
	}
	return nil
}

// ApplyCMOSDiagExpert applies validated opt-in expert register writes or restores stock values.
func (c *ProbeClient) ApplyCMOSDiagExpert(opts CMOSDiagExpertOptions) ([]string, error) {
	if err := ValidateCMOSDiagExpertOptions(opts); err != nil {
		return nil, err
	}
	var actions []string
	if opts.Restore {
		n1, err1 := c.Spi8Restore(0x1300)
		n2, err2 := c.Spi8Restore(0x1400)
		if err1 != nil && err2 != nil {
			return nil, fmt.Errorf("restore 0x1300/0x1400 failed: %v; %v", err1, err2)
		}
		actions = append(actions, fmt.Sprintf("restored SPI8 overrides (0x1300:%d, 0x1400:%d)", n1, n2))
	}
	if opts.CalibReg != nil {
		v := *opts.CalibReg & 0x07
		res, err := c.Spi8Write(Spi8WriteOptions{
			Reg:    0x1300,
			Val:    v,
			Mask:   0x07,
			VDSync: true,
			TTLVDs: opts.TTLVDs,
		})
		if err != nil {
			return actions, fmt.Errorf("write 0x1300=0x%02x: %w", v, err)
		}
		actions = append(actions, fmt.Sprintf("wrote 0x1300[2:0] %s -> %s (vd_sync=true, ttl=%d)", res.PrevValHex, res.AppliedHex, opts.TTLVDs))
	}
	if opts.PostADCGain != nil {
		v := *opts.PostADCGain & 0x01
		res, err := c.Spi8Write(Spi8WriteOptions{
			Reg:    0x1400,
			Val:    v,
			Mask:   0x01,
			VDSync: true,
			TTLVDs: opts.TTLVDs,
		})
		if err != nil {
			return actions, fmt.Errorf("write 0x1400=0x%02x: %w", v, err)
		}
		actions = append(actions, fmt.Sprintf("wrote 0x1400[0] %s -> %s (vd_sync=true, ttl=%d)", res.PrevValHex, res.AppliedHex, opts.TTLVDs))
	}
	return actions, nil
}

// ReadCMOSDiag performs a 100% read-only telemetry snapshot of IMX609 0x1300, 0x1400,
// 0x0166, 0x0084, 0x0001, live CTX HMAX/VMAX, SC2007 TG shadows, and CMOS die temperature.
func (c *ProbeClient) ReadCMOSDiag() (*CMOSDiagReport, error) {
	diagRegs := []uint16{0x1300, 0x1400, 0x0166, 0x0084, 0x0001}
	rep := &CMOSDiagReport{
		Schema:     CMOSDiagSchemaV1,
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Registers:  make([]CMOSDiagRegEntry, 0, len(diagRegs)),
	}
	for _, r := range diagRegs {
		b, err := c.Spi8Read(r, 1)
		if err != nil {
			return nil, fmt.Errorf("spi8-read 0x%04x: %w", r, err)
		}
		val := b[0]
		name, detail := DescribeIMX609Reg(r, val)
		rep.Registers = append(rep.Registers, CMOSDiagRegEntry{
			Reg:    r,
			RegHex: fmt.Sprintf("0x%04x", r),
			Name:   name,
			Val:    val,
			ValHex: fmt.Sprintf("0x%02x", val),
			Detail: detail,
		})
		switch r {
		case 0x1300:
			rep.Reg1300Calib = val & 0x07
		case 0x1400:
			rep.Reg1400PostGain = val
		case 0x0166:
			rep.Reg0166SlvsL1 = val
		case 0x0084:
			rep.Reg0084FDGSel = val
		case 0x0001:
			rep.Reg0001ModeID = val
		}
	}

	if ctxRes, err := c.NativeMemReadEx(Z8SensorCTXBaseVA, Z8SensorCTXReadLen, 0); err == nil && ctxRes != nil && !ctxRes.Faulted && len(ctxRes.Data) >= 0xF8 {
		rep.CTXValid = true
		rep.CTXModeID = binary.LittleEndian.Uint32(ctxRes.Data[0x00:0x04])
		rep.CTXVMAX = binary.LittleEndian.Uint16(ctxRes.Data[0xEA:0xEC])
		rep.CTXHMAX = binary.LittleEndian.Uint16(ctxRes.Data[0xF6:0xF8])
		if rep.CTXHMAX > 0 && rep.CTXVMAX > 0 {
			rep.CTXCalcFPS = roundFloat(Z8TGClockHz/(float64(rep.CTXHMAX)*float64(rep.CTXVMAX)), 3)
		}
	}

	if tgRes, err := c.NativeMemReadEx(Z8TGShadowBaseVA, Z8TGShadowReadLen, 0); err == nil && tgRes != nil && !tgRes.Faulted && len(tgRes.Data) >= int(Z8TGShadowReadLen) {
		if chs, derr := DecodeTGShadowBlock(tgRes.Data); derr == nil {
			rep.TGShadowValid = true
			rep.TGShadows = chs
		}
	}

	if tempC, ok := readCMOSTempBestEffort(c); ok {
		rep.TempAvailable = true
		rep.CMOSTempC = roundFloat(tempC, 2)
	}
	return rep, nil
}

// PrintCMOSDiagReport renders a concise human-readable summary of ReadCMOSDiag.
func PrintCMOSDiagReport(w io.Writer, rep *CMOSDiagReport) {
	if rep == nil {
		return
	}
	tempStr := "n/a"
	if rep.TempAvailable {
		tempStr = fmt.Sprintf("%.2f C", rep.CMOSTempC)
	}
	fmt.Fprintf(w, "Nikon Z 8 IMX609 Live CMOS Telemetry (CMOS temp=%s)\n", tempStr)
	for _, r := range rep.Registers {
		fmt.Fprintf(w, "  %s %-14s = %s  (%s)\n", r.RegHex, r.Name, r.ValHex, r.Detail)
	}
	if rep.CTXValid {
		fmt.Fprintf(w, "  CTX (0x%010x) : mode=%d  HMAX=%d  VMAX=%d  (calc %.3f fps)\n",
			Z8SensorCTXBaseVA, rep.CTXModeID, rep.CTXHMAX, rep.CTXVMAX, rep.CTXCalcFPS)
	} else {
		fmt.Fprintf(w, "  CTX (0x%010x) : unavailable (native PTP mem-read inactive)\n", Z8SensorCTXBaseVA)
	}
	if rep.TGShadowValid {
		for _, ch := range rep.TGShadows {
			fmt.Fprintf(w, "  TG Shadow %-3s (%s): HMAX=%d (0x%04x)  VMAX=%d (0x%05x)  (calc %.3f fps)\n",
				ch.Channel, ch.BaseVA, ch.HMAX, ch.HMAXM1, ch.VMAX, ch.VMAXM1, ch.CalcFPS)
		}
	}
	if len(rep.ExpertActions) > 0 {
		fmt.Fprintf(w, "  Expert Actions  : %s\n", strings.Join(rep.ExpertActions, "; "))
	}
}
