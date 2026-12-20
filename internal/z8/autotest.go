// SPDX-License-Identifier: Apache-2.0
// Clean-room Automated Live Regression Runner, OTA Sync Planner, and Pure-Go
// Binary Media Container Inspector (.HIF / .MOV / .MP4 / .NEV / .NEF) for
// Nikon Z 8 (v3.12) NKNMOD + NKNPROBE USB Auto-Debug.
//
// Zero camera firmware bytes and zero external tool dependencies.
package z8

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"nknopen/internal/cmds"
	"nknopen/internal/transport"
)

// ============================================================================
// 1. OTA Sync Planner & Applier (CheckOTASync / ApplyOTASync)
// ============================================================================

// OTASyncPlan describes local dist/ NKNM headers vs live camera CRC-32 state.
type OTASyncPlan struct {
	DistDir         string         `json:"dist_dir"`
	Slot            string         `json:"slot"`
	ProbePath       string         `json:"probe_path,omitempty"`
	ModPath         string         `json:"mod_path,omitempty"`
	LocalProbeCRC   uint32         `json:"local_probe_crc32"`
	LocalProbeSize  uint32         `json:"local_probe_size"`
	LocalProbeBuild string         `json:"local_probe_build,omitempty"`
	LiveProbeCRC    uint32         `json:"live_probe_crc32"`
	LiveProbeSize   uint32         `json:"live_probe_size"`
	LiveProbeBuild  string         `json:"live_probe_build,omitempty"`
	NeedProbe       bool           `json:"need_probe"`
	LocalModCRC     uint32         `json:"local_mod_crc32"`
	LocalModSize    uint32         `json:"local_mod_size"`
	LocalModBuild   string         `json:"local_mod_build,omitempty"`
	LiveModCRC      uint32         `json:"live_mod_crc32"`
	LiveModSize     uint32         `json:"live_mod_size"`
	LiveModBuild    string         `json:"live_mod_build,omitempty"`
	NeedMod         bool           `json:"need_mod"`
	ReloadDelay     time.Duration  `json:"-"`
	ProbePush       *OTAPushResult `json:"probe_push,omitempty"`
	ModPush         *OTAPushResult `json:"mod_push,omitempty"`
}

// UpToDate reports whether both live NKNPROBE and live NKNMOD match local dist binaries.
func (p *OTASyncPlan) UpToDate() bool {
	if p == nil {
		return true
	}
	return !p.NeedProbe && !p.NeedMod
}

// CheckOTASync inspects local NKNPROBE.BIN and NKNMOD.BIN in distDir against live
// camera Health() / ReadStatus() CRCs and sizes and returns an OTASyncPlan.
func CheckOTASync(cli *ProbeClient, distDir string, slot byte) (*OTASyncPlan, error) {
	if strings.TrimSpace(distDir) == "" {
		return nil, fmt.Errorf("OTA sync distDir cannot be empty")
	}
	slotStr := ""
	if slot == 'A' || slot == 'a' {
		slotStr = "A"
	} else if slot == 'B' || slot == 'b' {
		slotStr = "B"
	} else if slot != 0 {
		return nil, fmt.Errorf("invalid OTA sync slot %q (want 'A', 'B', or 0)", slot)
	}

	plan := &OTASyncPlan{
		DistDir:     distDir,
		Slot:        slotStr,
		ReloadDelay: 300 * time.Millisecond,
	}

	probePath := filepath.Join(distDir, NKNProbeFileName)
	if _, err := os.Stat(probePath); err == nil {
		_, info, tid, _, verr := ValidateNKNModuleForOTA(probePath)
		if verr != nil {
			return nil, fmt.Errorf("validate local %s: %w", probePath, verr)
		}
		if tid != NKNOTATargetProbe {
			return nil, fmt.Errorf("local %s has unexpected OTA target %d (want %d)", probePath, tid, NKNOTATargetProbe)
		}
		plan.ProbePath = probePath
		plan.LocalProbeCRC = info.Header.PayloadCRC32
		plan.LocalProbeSize = info.Header.PayloadSize
		plan.LocalProbeBuild = info.Header.BuildTag
	}

	modPath := filepath.Join(distDir, NKNModFileName)
	if _, err := os.Stat(modPath); err == nil {
		_, info, tid, _, verr := ValidateNKNModuleForOTA(modPath)
		if verr != nil {
			return nil, fmt.Errorf("validate local %s: %w", modPath, verr)
		}
		if tid != NKNOTATargetMod {
			return nil, fmt.Errorf("local %s has unexpected OTA target %d (want %d)", modPath, tid, NKNOTATargetMod)
		}
		plan.ModPath = modPath
		plan.LocalModCRC = info.Header.PayloadCRC32
		plan.LocalModSize = info.Header.PayloadSize
		plan.LocalModBuild = info.Header.BuildTag
	}

	if plan.ProbePath == "" && plan.ModPath == "" {
		return nil, fmt.Errorf("neither %s nor %s found in %s", NKNProbeFileName, NKNModFileName, distDir)
	}

	// Read live module CRCs from Health() first, falling back to ReadStatus().
	if hr, err := cli.Health(); err == nil && hr != nil {
		plan.LiveProbeCRC = hr.ProbePayloadCRC32
		plan.LiveProbeSize = hr.ProbePayloadSize
		plan.LiveProbeBuild = hr.ProbeBuild
		plan.LiveModCRC = hr.ModPayloadCRC32
		plan.LiveModSize = hr.ModPayloadSize
		plan.LiveModBuild = hr.ModBuild
	} else {
		st, serr := cli.ReadStatus()
		if serr != nil {
			return nil, fmt.Errorf("query live module CRCs failed (health=%v, status=%v)", err, serr)
		}
		plan.LiveProbeCRC = st.Mailbox.OvlCRC32
		plan.LiveProbeSize = st.Mailbox.OvlPayloadSize
		plan.LiveModSize = st.Diag.PayloadSize
		if strings.HasPrefix(st.Diag.PayloadCRC32, "0x") {
			var parsed uint32
			_, _ = fmt.Sscanf(st.Diag.PayloadCRC32, "0x%x", &parsed)
			plan.LiveModCRC = parsed
		}
	}

	if plan.ProbePath != "" {
		plan.NeedProbe = plan.LiveProbeCRC != plan.LocalProbeCRC || plan.LiveProbeSize != plan.LocalProbeSize
	}
	if plan.ModPath != "" {
		plan.NeedMod = plan.LiveModCRC != plan.LocalModCRC || plan.LiveModSize != plan.LocalModSize
	}
	return plan, nil
}

// ApplyOTASync streams outdated NKNPROBE.BIN first (reload_mode=1), waits briefly,
// then streams outdated NKNMOD.BIN (reload_mode=1).
func ApplyOTASync(cli *ProbeClient, plan *OTASyncPlan, log io.Writer) error {
	if plan == nil || plan.UpToDate() {
		if log != nil {
			fmt.Fprintln(log, "[ota-sync] Camera NKNPROBE & NKNMOD already up to date.")
		}
		return nil
	}
	delay := plan.ReloadDelay
	if delay <= 0 {
		delay = 300 * time.Millisecond
	}
	if plan.NeedProbe {
		if log != nil {
			fmt.Fprintf(log, "[ota-sync] Streaming %s (live=0x%08x -> local=0x%08x)...\n",
				plan.ProbePath, plan.LiveProbeCRC, plan.LocalProbeCRC)
		}
		res, err := cli.PushNKNModule(plan.ProbePath, OTAPushOpts{
			Slot:       plan.Slot,
			Reload:     true,
			ReloadWait: delay,
			Progress:   log,
		})
		plan.ProbePush = res
		if err != nil {
			return fmt.Errorf("OTA sync NKNPROBE failed: %w", err)
		}
		if plan.NeedMod {
			time.Sleep(delay)
		}
	}
	if plan.NeedMod {
		if log != nil {
			fmt.Fprintf(log, "[ota-sync] Streaming %s (live=0x%08x -> local=0x%08x)...\n",
				plan.ModPath, plan.LiveModCRC, plan.LocalModCRC)
		}
		res, err := cli.PushNKNModule(plan.ModPath, OTAPushOpts{
			Slot:       plan.Slot,
			Reload:     true,
			ReloadWait: delay,
			Progress:   log,
		})
		plan.ModPush = res
		if err != nil {
			return fmt.Errorf("OTA sync NKNMOD failed: %w", err)
		}
	}
	return nil
}

// ============================================================================
// 2. Pure-Go Binary Media Container Inspector (.HIF / .MOV / .MP4 / .NEV / .NEF)
// ============================================================================

// MediaInspection holds lightweight container-level verification fields parsed purely in Go.
type MediaInspection struct {
	Filename       string   `json:"filename"`
	ByteLen        int      `json:"byte_len"`
	Container      string   `json:"container"` // "HEIF", "ISOBMFF", "TIFF/NEF", "UNKNOWN"
	MajorBrand     string   `json:"major_brand,omitempty"`
	CompatBrands   []string `json:"compat_brands,omitempty"`
	VideoWidth     uint32   `json:"video_width,omitempty"`
	VideoHeight    uint32   `json:"video_height,omitempty"`
	RotationDeg    int      `json:"rotation_deg,omitempty"`
	TkhdMatrix     []int32  `json:"tkhd_matrix,omitempty"`
	VideoCodecs    []string `json:"video_codecs,omitempty"`
	ColrType       string   `json:"colr_type,omitempty"`
	ColorPrimaries uint16   `json:"color_primaries,omitempty"`
	ColorTransfer  uint16   `json:"color_transfer,omitempty"`
	ColorMatrix    uint16   `json:"color_matrix,omitempty"`
	FullRange      bool     `json:"full_range,omitempty"`
	HasRICC        bool     `json:"has_ricc,omitempty"`
	RICCSize       int      `json:"ricc_size,omitempty"`
	HasHLGTransfer bool     `json:"has_hlg_transfer,omitempty"`
	IsSDRHEIF      bool     `json:"is_sdr_heif,omitempty"`
	HasHVCC        bool     `json:"has_hvcc,omitempty"`
	HEVCProfile    uint8    `json:"hevc_profile,omitempty"`
	HEVCBitDepth   uint8    `json:"hevc_bit_depth,omitempty"`
	IsHEVCMain10   bool     `json:"is_hevc_main10,omitempty"`
	HasAVCC        bool     `json:"has_avcc,omitempty"`
	AVCProfile     uint8    `json:"avc_profile,omitempty"`
	AVCLevel       uint8    `json:"avc_level,omitempty"`
	AVCSPSLen      uint16   `json:"avc_sps_len,omitempty"`
	HasRedLog3G10  bool     `json:"has_red_log3g10,omitempty"`
	MDTATags       []string `json:"mdta_tags,omitempty"`
	ValidTIFF      bool     `json:"valid_tiff,omitempty"`
	TIFFByteOrder  string   `json:"tiff_byte_order,omitempty"`
	IFD0Count      int      `json:"ifd0_count,omitempty"`
	Make           string   `json:"make,omitempty"`
	Model          string   `json:"model,omitempty"`
	Orientation    uint16   `json:"orientation,omitempty"`
	Software       string   `json:"software,omitempty"`
	ExifFound      bool     `json:"exif_found,omitempty"`
	ExifISO        uint16   `json:"exif_iso,omitempty"`
	ExifUserComm   string   `json:"exif_user_comment,omitempty"`
	Notes          []string `json:"notes,omitempty"`
}

// InspectMediaBytes performs zero-external-tool pure-Go binary inspection of
// Nikon Z 8 .HIF, .MOV, .MP4, .NEV, and .NEF container bytes.
func InspectMediaBytes(filename string, data []byte) *MediaInspection {
	ins := &MediaInspection{
		Filename:  filename,
		ByteLen:   len(data),
		Container: "UNKNOWN",
	}
	if len(data) < 8 {
		ins.Notes = append(ins.Notes, "payload < 8 bytes")
		return ins
	}

	// Check TIFF / NEF header ("II\x2A\x00" or "MM\x00\x2A").
	if (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00) ||
		(data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A) {
		inspectTIFF(data, ins)
		return ins
	}

	// Check ISO-BMFF box layout (starts with ftyp, wide, free, moov, or mdat).
	topType := string(data[4:8])
	if topType == "ftyp" || topType == "moov" || topType == "wide" || topType == "free" || topType == "mdat" {
		ins.Container = "ISOBMFF"
		walkISOBMFFBoxes(data, 0, ins)
		low := strings.ToLower(filename)
		if ins.MajorBrand == "heic" || ins.MajorBrand == "mif1" || ins.MajorBrand == "heix" || strings.HasSuffix(low, ".hif") {
			ins.Container = "HEIF"
			ins.IsSDRHEIF = !ins.HasHLGTransfer && (ins.MajorBrand == "heic" || ins.MajorBrand == "mif1" || ins.MajorBrand == "heix")
		}
		return ins
	}

	ins.Notes = append(ins.Notes, fmt.Sprintf("unrecognized header %02x%02x%02x%02x %q", data[0], data[1], data[2], data[3], topType))
	return ins
}

func isPrintableFourCC(b []byte) bool {
	if len(b) != 4 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

func appendUniqueStr(dst []string, s string) []string {
	for _, x := range dst {
		if x == s {
			return dst
		}
	}
	return append(dst, s)
}

func walkISOBMFFBoxes(buf []byte, depth int, ins *MediaInspection) {
	if depth > 12 {
		return
	}
	be := binary.BigEndian
	off := 0
	for off+8 <= len(buf) {
		sz32 := be.Uint32(buf[off : off+4])
		boxType := buf[off+4 : off+8]
		hdrLen := 8
		var boxSize uint64
		if sz32 == 0 {
			boxSize = uint64(len(buf) - off)
		} else if sz32 == 1 {
			if off+16 > len(buf) {
				break
			}
			boxSize = be.Uint64(buf[off+8 : off+16])
			hdrLen = 16
		} else {
			boxSize = uint64(sz32)
		}
		if boxSize < uint64(hdrLen) || uint64(off)+boxSize > uint64(len(buf)) {
			break
		}
		body := buf[off+hdrLen : off+int(boxSize)]
		t := string(boxType)

		switch t {
		case "ftyp":
			if len(body) >= 4 && isPrintableFourCC(body[0:4]) {
				ins.MajorBrand = string(body[0:4])
			}
			for p := 8; p+4 <= len(body); p += 4 {
				if isPrintableFourCC(body[p : p+4]) {
					ins.CompatBrands = appendUniqueStr(ins.CompatBrands, string(body[p:p+4]))
				}
			}

		case "tkhd":
			parseTkhdBox(body, ins)

		case "stsd":
			parseStsdBox(body, depth+1, ins)

		case "colr":
			parseColrBox(body, ins)

		case "rICC":
			ins.HasRICC = true
			ins.RICCSize = len(body)
			if ins.ColrType == "" {
				ins.ColrType = "rICC"
			}

		case "hvcC":
			parseHvccBox(body, ins)

		case "avcC":
			parseAvccBox(body, ins)

		case "keys":
			parseMDTAKeysBox(body, ins)

		case "mdta":
			scanMDTABytes(body, ins)

		case "meta":
			// ISO-BMFF meta is a FullBox (4B version+flags) in HEIF/MP4, or raw container in some QuickTime MOVs.
			if len(body) >= 12 {
				if isBoxHeaderAt(body, 4) {
					walkISOBMFFBoxes(body[4:], depth+1, ins)
				} else if isBoxHeaderAt(body, 0) {
					walkISOBMFFBoxes(body, depth+1, ins)
				}
			}

		case "moov", "trak", "mdia", "minf", "stbl", "iprp", "ipco", "udta", "edts", "ilst":
			scanMDTABytes(body, ins)
			walkISOBMFFBoxes(body, depth+1, ins)
		}

		off += int(boxSize)
	}
}

func isBoxHeaderAt(buf []byte, pos int) bool {
	if pos+8 > len(buf) {
		return false
	}
	sz := binary.BigEndian.Uint32(buf[pos : pos+4])
	if sz < 8 || pos+int(sz) > len(buf) {
		return false
	}
	return isPrintableFourCC(buf[pos+4 : pos+8])
}

func parseTkhdBox(body []byte, ins *MediaInspection) {
	if len(body) < 84 {
		return
	}
	be := binary.BigEndian
	ver := body[0]
	matOff := 40
	if ver == 1 {
		if len(body) < 96 {
			return
		}
		matOff = 52
	}
	w := be.Uint32(body[matOff+36:matOff+40]) >> 16
	h := be.Uint32(body[matOff+40:matOff+44]) >> 16
	if w == 0 || h == 0 {
		return // skip audio / timecode tracks
	}
	ins.VideoWidth = w
	ins.VideoHeight = h
	mat := make([]int32, 9)
	for i := 0; i < 9; i++ {
		mat[i] = int32(be.Uint32(body[matOff+i*4 : matOff+i*4+4]))
	}
	ins.TkhdMatrix = mat
	a, b, c, d := mat[0], mat[1], mat[3], mat[4]
	switch {
	case a == 0 && b > 0 && c < 0 && d == 0:
		ins.RotationDeg = 90
	case a < 0 && b == 0 && c == 0 && d < 0:
		ins.RotationDeg = 180
	case a == 0 && b < 0 && c > 0 && d == 0:
		ins.RotationDeg = 270
	default:
		ins.RotationDeg = 0
	}
}

func parseStsdBox(body []byte, depth int, ins *MediaInspection) {
	if len(body) < 8 {
		return
	}
	be := binary.BigEndian
	entryCnt := be.Uint32(body[4:8])
	off := 8
	for i := uint32(0); i < entryCnt && off+8 <= len(body); i++ {
		sz := int(be.Uint32(body[off : off+4]))
		if sz < 8 || off+sz > len(body) {
			break
		}
		fcc := body[off+4 : off+8]
		if isPrintableFourCC(fcc) {
			code := string(fcc)
			if isKnownVideoCodec(code) {
				ins.VideoCodecs = appendUniqueStr(ins.VideoCodecs, code)
				// VisualSampleEntry fixed header is 78 bytes after the 8-byte box header (total 86B).
				entryBody := body[off+8 : off+sz]
				if len(entryBody) > 78 {
					walkISOBMFFBoxes(entryBody[78:], depth, ins)
				}
			}
		}
		off += sz
	}
}

func isKnownVideoCodec(fcc string) bool {
	switch fcc {
	case "apch", "apcn", "apcs", "apco", "ap4h", "ap4x", "aprh", "aprn",
		"hvc1", "hev1", "avc1", "avc3", "ncrv", "mp4v", "dvh1", "dvhe":
		return true
	default:
		return false
	}
}

func parseColrBox(body []byte, ins *MediaInspection) {
	if len(body) < 4 || !isPrintableFourCC(body[0:4]) {
		return
	}
	ct := string(body[0:4])
	ins.ColrType = ct
	switch ct {
	case "rICC":
		ins.HasRICC = true
		ins.RICCSize = len(body) - 4
	case "nclx", "nclc":
		if len(body) >= 10 {
			be := binary.BigEndian
			ins.ColorPrimaries = be.Uint16(body[4:6])
			ins.ColorTransfer = be.Uint16(body[6:8])
			ins.ColorMatrix = be.Uint16(body[8:10])
			if ct == "nclx" && len(body) >= 11 {
				ins.FullRange = (body[10] & 0x80) != 0
			}
			if ins.ColorTransfer == 18 {
				ins.HasHLGTransfer = true
			}
		}
	}
}

func parseHvccBox(body []byte, ins *MediaInspection) {
	if len(body) < 18 {
		return
	}
	ins.HasHVCC = true
	ins.HEVCProfile = body[1] & 0x1F
	ins.HEVCBitDepth = 8 + (body[16] & 0x07)
	ins.IsHEVCMain10 = ins.HEVCProfile == 2 || ins.HEVCBitDepth == 10
}

func parseAvccBox(body []byte, ins *MediaInspection) {
	if len(body) < 8 {
		return
	}
	ins.HasAVCC = true
	ins.AVCProfile = body[1]
	ins.AVCLevel = body[3]
	if (body[5] & 0x1F) > 0 {
		ins.AVCSPSLen = binary.BigEndian.Uint16(body[6:8])
	}
}

func parseMDTAKeysBox(body []byte, ins *MediaInspection) {
	if len(body) < 8 {
		return
	}
	be := binary.BigEndian
	cnt := be.Uint32(body[4:8])
	off := 8
	for i := uint32(0); i < cnt && off+8 <= len(body); i++ {
		sz := int(be.Uint32(body[off : off+4]))
		if sz < 8 || off+sz > len(body) {
			break
		}
		ns := string(body[off+4 : off+8])
		if ns == "mdta" {
			tag := strings.TrimRight(string(body[off+8:off+sz]), "\x00")
			if tag != "" {
				ins.MDTATags = appendUniqueStr(ins.MDTATags, tag)
				if tag == "com.red.rwg.log3g10" {
					ins.HasRedLog3G10 = true
				}
			}
		}
		off += sz
	}
	scanMDTABytes(body, ins)
}

func scanMDTABytes(body []byte, ins *MediaInspection) {
	if bytes.Contains(body, []byte("com.red.rwg.log3g10")) {
		ins.HasRedLog3G10 = true
		ins.MDTATags = appendUniqueStr(ins.MDTATags, "com.red.rwg.log3g10")
	}
	if bytes.Contains(body, []byte("com.apple.proapps.customcolor")) {
		ins.MDTATags = appendUniqueStr(ins.MDTATags, "com.apple.proapps.customcolor")
	}
}

func inspectTIFF(data []byte, ins *MediaInspection) {
	ins.Container = "TIFF/NEF"
	ins.ValidTIFF = true
	var bo binary.ByteOrder = binary.LittleEndian
	ins.TIFFByteOrder = "LE"
	if data[0] == 'M' {
		bo = binary.BigEndian
		ins.TIFFByteOrder = "BE"
	}
	ifd0Off := int(bo.Uint32(data[4:8]))
	if ifd0Off < 8 || ifd0Off+2 > len(data) {
		ins.Notes = append(ins.Notes, "invalid IFD0 offset")
		return
	}
	cnt := int(bo.Uint16(data[ifd0Off : ifd0Off+2]))
	ins.IFD0Count = cnt

	readIFDStr := func(valOff, count uint32) string {
		if count == 0 {
			return ""
		}
		if count <= 4 {
			var b [4]byte
			bo.PutUint32(b[:], valOff)
			return decodeCStrASCII(b[:count])
		}
		start := int(valOff)
		end := start + int(count)
		if start < 0 || end > len(data) || end < start {
			return ""
		}
		return decodeCStrASCII(data[start:end])
	}
	readShortOrLong := func(typ uint16, rawField []byte) uint32 {
		if typ == 3 {
			return uint32(bo.Uint16(rawField[0:2]))
		}
		return bo.Uint32(rawField[0:4])
	}

	var exifOff int
	pos := ifd0Off + 2
	for i := 0; i < cnt && pos+12 <= len(data); i++ {
		tag := bo.Uint16(data[pos : pos+2])
		typ := bo.Uint16(data[pos+2 : pos+4])
		num := bo.Uint32(data[pos+4 : pos+8])
		valBytes := data[pos+8 : pos+12]
		valU32 := bo.Uint32(valBytes)
		switch tag {
		case 0x0100: // ImageWidth
			ins.VideoWidth = readShortOrLong(typ, valBytes)
		case 0x0101: // ImageLength
			ins.VideoHeight = readShortOrLong(typ, valBytes)
		case 0x010F: // Make
			ins.Make = readIFDStr(valU32, num)
		case 0x0110: // Model
			ins.Model = readIFDStr(valU32, num)
		case 0x0112: // Orientation
			ins.Orientation = uint16(readShortOrLong(typ, valBytes))
		case 0x0131: // Software
			ins.Software = readIFDStr(valU32, num)
		case 0x8769: // ExifIFD
			exifOff = int(valU32)
		}
		pos += 12
	}

	if exifOff >= 8 && exifOff+2 <= len(data) {
		ins.ExifFound = true
		ecnt := int(bo.Uint16(data[exifOff : exifOff+2]))
		epos := exifOff + 2
		for i := 0; i < ecnt && epos+12 <= len(data); i++ {
			tag := bo.Uint16(data[epos : epos+2])
			typ := bo.Uint16(data[epos+2 : epos+4])
			num := bo.Uint32(data[epos+4 : epos+8])
			valBytes := data[epos+8 : epos+12]
			valU32 := bo.Uint32(valBytes)
			switch tag {
			case 0x8827: // ISOSpeedRatings
				ins.ExifISO = uint16(readShortOrLong(typ, valBytes))
			case 0x9286: // UserComment (8B charset prefix + ASCII)
				start := int(valU32)
				end := start + int(num)
				if num > 8 && start >= 0 && end <= len(data) {
					ins.ExifUserComm = decodeCStrASCII(data[start+8 : end])
				}
			}
			epos += 12
		}
	}
}

// ============================================================================
// 3. Automated Live Regression Runner (RunAutoTest)
// ============================================================================

// AllAutoTestSuites lists every concrete suite in canonical execution order.
var AllAutoTestSuites = []string{
	"smoke", "bheq", "dualgain", "timing", "heif",
	"opengate", "desqueeze", "vlog", "codec", "rawpre", "rollback",
}

// ResolveAutoTestSuites expands aliases ("all", "still", "video", "sensor") and CSV lists.
func ResolveAutoTestSuites(spec string) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		spec = "all"
	}
	aliasMap := map[string][]string{
		"all":    AllAutoTestSuites,
		"still":  {"smoke", "bheq", "dualgain", "heif", "rawpre"},
		"video":  {"opengate", "desqueeze", "vlog", "codec"},
		"sensor": {"bheq", "dualgain", "timing"},
	}
	valid := map[string]bool{}
	for _, s := range AllAutoTestSuites {
		valid[s] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, tok := range strings.Split(spec, ",") {
		k := strings.ToLower(strings.TrimSpace(tok))
		if k == "" {
			continue
		}
		if expanded, ok := aliasMap[k]; ok {
			for _, s := range expanded {
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
			continue
		}
		if !valid[k] {
			return nil, fmt.Errorf("unknown autotest suite %q (valid: all|still|video|sensor|%s)",
				tok, strings.Join(AllAutoTestSuites, "|"))
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no autotest suites resolved from %q", spec)
	}
	return out, nil
}

// AutoTestOpts configures RunAutoTest.
type AutoTestOpts struct {
	Suite         string        // "all", "smoke", "still", "video", "sensor", or CSV
	OutDir        string        // optional output dir for autotest_report.json & crash dumps
	SyncOTADir    string        // optional dist dir to check & OTA-sync before testing
	OTASlot       byte          // 0=auto, 'A', or 'B'
	PullMedia     bool          // pull & inspect newest card object after capture
	NoCapture     bool          // skip live shutter/movie triggers (config+audit+health only)
	SwitchMode    bool          // call 0x90C2(1)+0x945C(3) for video suites
	MovieDuration time.Duration // movie capture duration for video suites (default 1500ms)
	Progress      io.Writer
}

// AutoTestCaseResult records the pass/fail outcome and telemetry of one regression suite.
type AutoTestCaseResult struct {
	Suite          string           `json:"suite"`
	Passed         bool             `json:"passed"`
	SkippedCapture bool             `json:"skipped_capture,omitempty"`
	DurationMs     int64            `json:"duration_ms"`
	ActivePatches  uint32           `json:"active_patches"`
	AuditOK        bool             `json:"audit_ok"`
	CrashDelta     uint32           `json:"crash_delta"`
	NKDLEvtDelta   uint32           `json:"nkdl_evt_delta"`
	MeasuredFPS    float64          `json:"measured_fps,omitempty"`
	MediaFile      string           `json:"media_file,omitempty"`
	MediaInspect   *MediaInspection `json:"media_inspect,omitempty"`
	ForensicFiles  []string         `json:"forensic_files,omitempty"`
	Error          string           `json:"error,omitempty"`
	Notes          string           `json:"notes,omitempty"`
}

// AutoTestReport aggregates all suite outcomes and pre/post system state.
type AutoTestReport struct {
	CapturedAt        string               `json:"captured_at"`
	ElapsedMs         int64                `json:"elapsed_ms"`
	SuitesRequested   []string             `json:"suites_requested"`
	PassedCount       int                  `json:"passed_count"`
	FailedCount       int                  `json:"failed_count"`
	AllPassed         bool                 `json:"all_passed"`
	SnapshotRestored  bool                 `json:"snapshot_restored"`
	InitialCrashCount uint32               `json:"initial_crash_count"`
	FinalCrashCount   uint32               `json:"final_crash_count"`
	InitialNKDLEvt    uint32               `json:"initial_nkdl_evt_total"`
	FinalNKDLEvt      uint32               `json:"final_nkdl_evt_total"`
	OTAPlan           *OTASyncPlan         `json:"ota_plan,omitempty"`
	Cases             []AutoTestCaseResult `json:"cases"`
	ReportPath        string               `json:"report_path,omitempty"`
}

type autoTestCaseDef struct {
	suite    string
	kind     string // "smoke", "still", "video", "timing", "rollback"
	pairs    []ModCtlPair
	wantHEIF bool
}

func buildAutoTestCaseDef(suite string) autoTestCaseDef {
	switch suite {
	case "smoke":
		return autoTestCaseDef{suite: "smoke", kind: "smoke"}
	case "bheq":
		return autoTestCaseDef{suite: "bheq", kind: "still", pairs: []ModCtlPair{{Key: 34, Val: 2}}}
	case "dualgain":
		return autoTestCaseDef{suite: "dualgain", kind: "still", pairs: []ModCtlPair{{Key: 33, Val: 3}, {Key: 35, Val: 1}}}
	case "timing":
		return autoTestCaseDef{suite: "timing", kind: "timing", pairs: []ModCtlPair{{Key: 36, Val: 1}, {Key: 37, Val: 0}, {Key: 38, Val: 0}}}
	case "heif":
		return autoTestCaseDef{suite: "heif", kind: "still", pairs: []ModCtlPair{{Key: 42, Val: 1}}, wantHEIF: true}
	case "opengate":
		return autoTestCaseDef{suite: "opengate", kind: "video", pairs: []ModCtlPair{{Key: 7, Val: 1}}}
	case "desqueeze":
		return autoTestCaseDef{suite: "desqueeze", kind: "video", pairs: []ModCtlPair{{Key: 28, Val: 3}}}
	case "vlog":
		return autoTestCaseDef{suite: "vlog", kind: "video", pairs: []ModCtlPair{{Key: 43, Val: 1}}}
	case "codec":
		return autoTestCaseDef{suite: "codec", kind: "video", pairs: []ModCtlPair{{Key: 10, Val: 1}, {Key: 11, Val: 1}}}
	case "rawpre":
		return autoTestCaseDef{suite: "rawpre", kind: "still", pairs: []ModCtlPair{{Key: 0, Val: 1}}}
	case "rollback":
		return autoTestCaseDef{suite: "rollback", kind: "rollback"}
	default:
		return autoTestCaseDef{suite: suite, kind: "smoke"}
	}
}

// RunAutoTest executes the requested NKNMOD live regression suites with guaranteed
// RAM-snapshot save/restore, patch integrity auditing, EL1 crash detection +
// forensic NKCR/LIVE_CTX dumping, and optional media pull/inspection.
func RunAutoTest(sess transport.Session, b *cmds.Builder, cli *ProbeClient, opts AutoTestOpts) (*AutoTestReport, error) {
	suites, err := ResolveAutoTestSuites(opts.Suite)
	if err != nil {
		return nil, err
	}
	if opts.OutDir != "" {
		if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
			return nil, fmt.Errorf("create autotest out-dir %s: %w", opts.OutDir, err)
		}
	}
	movieDur := opts.MovieDuration
	if movieDur <= 0 {
		movieDur = 1500 * time.Millisecond
	}

	t0 := time.Now()
	rep := &AutoTestReport{
		CapturedAt:      t0.UTC().Format(time.RFC3339),
		SuitesRequested: suites,
		Cases:           make([]AutoTestCaseResult, 0, len(suites)),
	}

	logf := func(format string, args ...any) {
		if opts.Progress != nil {
			fmt.Fprintf(opts.Progress, format, args...)
		}
	}

	// Optional pre-test OTA sync.
	if strings.TrimSpace(opts.SyncOTADir) != "" {
		plan, oerr := CheckOTASync(cli, opts.SyncOTADir, opts.OTASlot)
		if oerr != nil {
			return rep, fmt.Errorf("pre-test OTA check: %w", oerr)
		}
		rep.OTAPlan = plan
		if !plan.UpToDate() {
			if aerr := ApplyOTASync(cli, plan, opts.Progress); aerr != nil {
				return rep, fmt.Errorf("pre-test OTA sync: %w", aerr)
			}
		}
	}

	// Save pre-test config into camera RAM and ALWAYS restore in defer!
	if _, err := cli.ModCtlSnapshotSave(); err != nil {
		return rep, fmt.Errorf("autotest pre-save snapshot: %w", err)
	}
	defer func() {
		if _, rerr := cli.ModCtlSnapshotRestore(); rerr == nil {
			rep.SnapshotRestored = true
		}
		rep.ElapsedMs = time.Since(t0).Milliseconds()
		if opts.OutDir != "" {
			rp := filepath.Join(opts.OutDir, "autotest_report.json")
			if raw, merr := json.MarshalIndent(rep, "", "  "); merr == nil {
				if os.WriteFile(rp, append(raw, '\n'), 0o644) == nil {
					rep.ReportPath = rp
				}
			}
		}
	}()

	// Record baseline NKCR crash count & NKDL event total.
	if hr, herr := cli.Health(); herr == nil && hr != nil {
		rep.InitialCrashCount = hr.NKCRCrashCount
		rep.InitialNKDLEvt = hr.NKDLEvtTotal
	} else if cr, cerr := cli.ReadCrashRing(); cerr == nil && cr != nil {
		rep.InitialCrashCount = cr.Header.TotalCrashes
	}
	rep.FinalCrashCount = rep.InitialCrashCount
	rep.FinalNKDLEvt = rep.InitialNKDLEvt

	dumpForensics := func(tag string, cr *AutoTestCaseResult) {
		if opts.OutDir == "" {
			return
		}
		if nkcr, nerr := cli.ReadCrashRing(); nerr == nil && nkcr != nil && len(nkcr.RawBytes) > 0 {
			p := filepath.Join(opts.OutDir, fmt.Sprintf("nkcr_%s.bin", tag))
			if os.WriteFile(p, nkcr.RawBytes, 0o644) == nil {
				cr.ForensicFiles = append(cr.ForensicFiles, p)
			}
		}
		if lctx, lerr := cli.LiveCtxSnap(); lerr == nil && lctx != nil && len(lctx.RawBytes) > 0 {
			p := filepath.Join(opts.OutDir, fmt.Sprintf("live_ctx_%s.bin", tag))
			if os.WriteFile(p, lctx.RawBytes, 0o644) == nil {
				cr.ForensicFiles = append(cr.ForensicFiles, p)
			}
		}
	}

	curCrashBase := rep.InitialCrashCount
	curNKDLBase := rep.InitialNKDLEvt

	for _, suite := range suites {
		def := buildAutoTestCaseDef(suite)
		ct0 := time.Now()
		res := AutoTestCaseResult{
			Suite:          suite,
			SkippedCapture: opts.NoCapture,
		}
		logf("[autotest] === suite %-10s ===\n", suite)

		// 1. Apply suite configuration (ephemeral + reset-first for clean isolation).
		var modState *ModCtlState
		var stepErr error
		switch def.kind {
		case "smoke":
			modState, stepErr = cli.ModCtlGetAll()
		case "rollback":
			modState, stepErr = cli.ModCtlAction(NKNMCtlActResetAll, 0)
		default:
			modState, stepErr = cli.ModCtlSetBatch(def.pairs, NKNMCtlFEphemeral|NKNMCtlFResetFirst)
		}
		if stepErr != nil {
			res.Error = fmt.Sprintf("configure: %v", stepErr)
			res.DurationMs = time.Since(ct0).Milliseconds()
			dumpForensics(suite, &res)
			rep.Cases = append(rep.Cases, res)
			rep.FailedCount++
			continue
		}
		res.ActivePatches = modState.ActivePatches

		// 2. Patch integrity audit: assert 0 clobbered, 0 reverted, 0 fault!
		audit, aerr := cli.AuditPatches()
		if aerr != nil {
			res.Error = fmt.Sprintf("audit: %v", aerr)
			res.DurationMs = time.Since(ct0).Milliseconds()
			dumpForensics(suite, &res)
			rep.Cases = append(rep.Cases, res)
			rep.FailedCount++
			continue
		}
		res.AuditOK = audit.ClobberedCount == 0 && audit.RevertedCount == 0 && audit.FaultCount == 0
		if !res.AuditOK {
			res.Error = fmt.Sprintf("patch audit failed: clobbered=%d reverted=%d fault=%d",
				audit.ClobberedCount, audit.RevertedCount, audit.FaultCount)
			res.DurationMs = time.Since(ct0).Milliseconds()
			dumpForensics(suite, &res)
			rep.Cases = append(rep.Cases, res)
			rep.FailedCount++
			continue
		}

		// 3. Optional live trigger (still capture, short movie record, or timing measure).
		didCapture := false
		if !opts.NoCapture {
			switch def.kind {
			case "still":
				if _, serr := Shoot(sess, b, ShootOptions{Media: "card", WithAF: false, Progress: opts.Progress}); serr != nil {
					stepErr = fmt.Errorf("still shoot: %w", serr)
				} else {
					didCapture = true
				}
			case "video":
				if _, merr := RecordMovie(sess, b, MovieRecOpts{
					Duration:       movieDur,
					SwitchToMovie:  opts.SwitchMode,
					RestoreToStill: opts.SwitchMode,
					Progress:       opts.Progress,
				}); merr != nil {
					stepErr = fmt.Errorf("movie record: %w", merr)
				} else {
					didCapture = true
				}
			}
		}
		if def.kind == "timing" && stepErr == nil {
			if tr, terr := cli.MeasureTiming(4, 1500); terr != nil {
				stepErr = fmt.Errorf("timing measure: %w", terr)
			} else if tr != nil {
				if tr.VDPeriodAvgUs > 0 {
					res.MeasuredFPS = 1e6 / float64(tr.VDPeriodAvgUs)
				}
				var linkErrs uint64
				for _, v := range ExtractSLVSECErrorMap(tr.LinkErrRegs) {
					linkErrs += uint64(v)
				}
				if linkErrs != 0 {
					stepErr = fmt.Errorf("SLVS-EC error registers non-zero during timing: total=%d", linkErrs)
				}
			}
		}
		if stepErr != nil {
			res.Error = stepErr.Error()
			res.DurationMs = time.Since(ct0).Milliseconds()
			dumpForensics(suite, &res)
			rep.Cases = append(rep.Cases, res)
			rep.FailedCount++
			continue
		}

		// 4. Post-check ModCtlGetAll() & Health() + mandatory EL1 crash check!
		postMod, perr := cli.ModCtlGetAll()
		if perr != nil {
			res.Error = fmt.Sprintf("post mod_ctl get: %v", perr)
			res.DurationMs = time.Since(ct0).Milliseconds()
			dumpForensics(suite, &res)
			rep.Cases = append(rep.Cases, res)
			rep.FailedCount++
			continue
		}
		res.ActivePatches = postMod.ActivePatches
		if postMod.CMOSSlvsAborted != 0 && def.kind == "timing" {
			res.Error = fmt.Sprintf("timing SLVS-EC guard aborted (cmos_slvs_aborted=%d)", postMod.CMOSSlvsAborted)
		}
		// Verify applied pairs persisted in live cfg[].
		if res.Error == "" {
			for _, p := range def.pairs {
				if int(p.Key) < len(postMod.Cfg) && uint16(postMod.Cfg[p.Key]) != p.Val {
					res.Error = fmt.Sprintf("cfg[%d] mismatch after apply: got %d want %d", p.Key, postMod.Cfg[p.Key], p.Val)
					break
				}
			}
		}

		// Check Health() for new EL1 crash (NKCR) and NKDL delta.
		var crashDetected bool
		if hr, herr := cli.Health(); herr == nil && hr != nil {
			if hr.NKCRCrashCount > curCrashBase {
				res.CrashDelta = hr.NKCRCrashCount - curCrashBase
				curCrashBase = hr.NKCRCrashCount
				rep.FinalCrashCount = hr.NKCRCrashCount
				crashDetected = true
			}
			if hr.NKDLEvtTotal >= curNKDLBase {
				res.NKDLEvtDelta = hr.NKDLEvtTotal - curNKDLBase
				curNKDLBase = hr.NKDLEvtTotal
				rep.FinalNKDLEvt = hr.NKDLEvtTotal
			}
		}
		if crashDetected {
			res.Error = fmt.Sprintf("NEW EL1 CRASH DETECTED (+%d crash, total=%d)", res.CrashDelta, rep.FinalCrashCount)
			res.DurationMs = time.Since(ct0).Milliseconds()
			dumpForensics(suite+"_crash", &res)
			rep.Cases = append(rep.Cases, res)
			rep.FailedCount++
			// Halt immediately on new EL1 crash to preserve forensics!
			break
		}

		// 5. Optional media pull + pure-Go container inspection.
		if res.Error == "" && opts.PullMedia && didCapture {
			objs, lerr := ListCardMedia(sess, b, 1)
			if lerr != nil {
				res.Error = fmt.Sprintf("list card media: %v", lerr)
			} else if len(objs) > 0 {
				latest := objs[len(objs)-1]
				res.MediaFile = latest.Filename
				blob, pullErr := PullMediaObject(sess, b, latest.Handle)
				if pullErr != nil {
					res.Error = fmt.Sprintf("pull media 0x%08x (%s): %v", latest.Handle, latest.Filename, pullErr)
				} else {
					ins := InspectMediaBytes(latest.Filename, blob)
					res.MediaInspect = ins
					if def.wantHEIF && !ins.IsSDRHEIF {
						res.Error = fmt.Sprintf("HEIF inspect failed: container=%s brand=%s hlg=%v", ins.Container, ins.MajorBrand, ins.HasHLGTransfer)
					}
				}
			}
		}

		res.DurationMs = time.Since(ct0).Milliseconds()
		if res.Error == "" {
			res.Passed = true
			rep.PassedCount++
		} else {
			dumpForensics(suite, &res)
			rep.FailedCount++
		}
		rep.Cases = append(rep.Cases, res)
	}

	rep.AllPassed = rep.FailedCount == 0 && len(rep.Cases) == len(suites)
	return rep, nil
}

// PrintAutoTestReport prints a concise structured summary table of RunAutoTest results.
func PrintAutoTestReport(w io.Writer, rep *AutoTestReport) {
	if w == nil || rep == nil {
		return
	}
	verdict := "PASS"
	if !rep.AllPassed {
		verdict = "FAIL"
	}
	fmt.Fprintf(w, "Nikon Z 8 Automated Live Regression Report [%s] (%d/%d passed, %dms)\n",
		verdict, rep.PassedCount, len(rep.Cases), rep.ElapsedMs)
	fmt.Fprintf(w, "  Snapshot Restored : %v | EL1 Crashes : %d -> %d | NKDL Events : %d -> %d\n",
		rep.SnapshotRestored, rep.InitialCrashCount, rep.FinalCrashCount, rep.InitialNKDLEvt, rep.FinalNKDLEvt)
	fmt.Fprintf(w, "  %-11s %-6s %7s %7s %-6s %7s  %s\n",
		"SUITE", "STATUS", "TIME", "PATCHES", "AUDIT", "CRASHES", "DETAIL")
	for _, c := range rep.Cases {
		st := "PASS"
		if !c.Passed {
			st = "FAIL"
		}
		auditStr := "OK"
		if !c.AuditOK {
			auditStr = "FAIL"
		}
		detail := c.Notes
		if c.Error != "" {
			detail = c.Error
		} else if c.MediaInspect != nil {
			detail = fmt.Sprintf("%s (%s %dx%d)", c.MediaFile, c.MediaInspect.Container, c.MediaInspect.VideoWidth, c.MediaInspect.VideoHeight)
		} else if c.MeasuredFPS > 0 {
			detail = fmt.Sprintf("measured=%.2ffps", c.MeasuredFPS)
		}
		fmt.Fprintf(w, "  %-11s %-6s %5dms %7d %-6s %+7d  %s\n",
			c.Suite, st, c.DurationMs, c.ActivePatches, auditStr, c.CrashDelta, detail)
	}
	if rep.ReportPath != "" {
		fmt.Fprintf(w, "  Report JSON       : %s\n", rep.ReportPath)
	}
}
