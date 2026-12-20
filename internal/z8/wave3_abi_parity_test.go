// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors
//
// Permanent automated C-to-Go Wave-3 ABI & Wire-Format Parity Test Suite.
// Parses the canonical C firmware headers/sources under firmware/nknmod/ and
// verifies bit-for-bit parity against the Go host codecs in internal/z8.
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
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// ============================================================================
// C Header / Source Parsing Helpers (Read-Only Verification Utilities)
// ============================================================================

func wave3ReadFirmwareFile(t *testing.T, relName string) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	p := filepath.Join(filepath.Dir(thisFile), "..", "..", "firmware", "nknmod", relName)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("firmware/nknmod source tree not present in public nknopen repo")
		}
		t.Fatalf("read canonical firmware file %s: %v", p, err)
	}
	return string(raw)
}

func wave3StripCComments(src string) string {
	var out strings.Builder
	out.Grow(len(src))
	i := 0
	for i < len(src) {
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					out.WriteByte('\n')
				}
				i++
			}
			if i+1 < len(src) {
				i += 2
			}
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		out.WriteByte(src[i])
		i++
	}
	return out.String()
}

var (
	reCDefineLine = regexp.MustCompile(`(?m)^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)[ \t]+([^\n]+)`)
	reCUintLit    = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*$`)
	reCShiftExpr  = regexp.MustCompile(`^\(?([0-9]+|0[xX][0-9a-fA-F]+)[uUlL]*\s*<<\s*([0-9]+)[uUlL]*\)?$`)
	reCBinaryExpr = regexp.MustCompile(`^\(?([A-Za-z0-9_]+)\s*([+-])\s*([A-Za-z0-9_]+)\)?$`)
	reCIdent      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reCStructOff  = regexp.MustCompile(`_Static_assert\s*\(\s*__builtin_offsetof\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)\s*==\s*([A-Za-z0-9_]+)\s*,`)
	reCSizeof     = regexp.MustCompile(`_Static_assert\s*\(\s*sizeof\s*\(\s*([A-Za-z0-9_]+)\s*\)\s*==\s*([A-Za-z0-9_]+)\s*,`)
)

func wave3ParseCDefinesRaw(src string) map[string]string {
	clean := wave3StripCComments(src)
	clean = strings.ReplaceAll(clean, "\\\n", " ")
	out := make(map[string]string)
	for _, m := range reCDefineLine.FindAllStringSubmatch(clean, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

func wave3ParseCUintLiteral(tok string) (uint64, bool) {
	s := strings.TrimSpace(tok)
	if !reCUintLit.MatchString(s) {
		return 0, false
	}
	s = strings.TrimRight(s, "uUlL")
	v, err := strconv.ParseUint(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func wave3EvalCExpr(expr string, defs map[string]string, depth int) (uint64, error) {
	if depth > 16 {
		return 0, fmt.Errorf("macro recursion depth exceeded for %q", expr)
	}
	s := strings.TrimSpace(expr)
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		inner := s[1 : len(s)-1]
		bal := 0
		balanced := true
		for i := 0; i < len(inner); i++ {
			switch inner[i] {
			case '(':
				bal++
			case ')':
				bal--
				if bal < 0 {
					balanced = false
				}
			}
		}
		if !balanced || bal != 0 {
			break
		}
		s = strings.TrimSpace(inner)
	}
	if v, ok := wave3ParseCUintLiteral(s); ok {
		return v, nil
	}
	// Split top-level bitwise OR expressions (e.g. NKN_HOST_CAP_CORE | NKN_HOST_CAP_ARENA).
	{
		var parts []string
		bal := 0
		start := 0
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '(':
				bal++
			case ')':
				bal--
			case '|':
				if bal == 0 {
					parts = append(parts, s[start:i])
					start = i + 1
				}
			}
		}
		if len(parts) > 0 {
			parts = append(parts, s[start:])
			var acc uint64
			for _, part := range parts {
				pv, err := wave3EvalCExpr(part, defs, depth+1)
				if err != nil {
					return 0, err
				}
				acc |= pv
			}
			return acc, nil
		}
	}
	if m := reCShiftExpr.FindStringSubmatch(s); m != nil {
		base, ok1 := wave3ParseCUintLiteral(m[1])
		sh, ok2 := wave3ParseCUintLiteral(m[2])
		if ok1 && ok2 && sh < 64 {
			return base << sh, nil
		}
		if !ok2 && reCIdent.MatchString(m[2]) {
			if shVal, err := wave3EvalCExpr(m[2], defs, depth+1); err == nil && ok1 && shVal < 64 {
				return base << shVal, nil
			}
		}
	}
	if m := reCBinaryExpr.FindStringSubmatch(s); m != nil {
		lhs, err1 := wave3EvalCExpr(m[1], defs, depth+1)
		rhs, err2 := wave3EvalCExpr(m[3], defs, depth+1)
		if err1 == nil && err2 == nil {
			if m[2] == "+" {
				return lhs + rhs, nil
			}
			return lhs - rhs, nil
		}
	}
	if reCIdent.MatchString(s) {
		if target, ok := defs[s]; ok {
			return wave3EvalCExpr(target, defs, depth+1)
		}
	}
	return 0, fmt.Errorf("cannot evaluate C constant expression %q", expr)
}

func wave3RequireDefineU64(t *testing.T, defs map[string]string, name string) uint64 {
	t.Helper()
	expr, ok := defs[name]
	if !ok {
		t.Fatalf("missing C #define %s", name)
	}
	v, err := wave3EvalCExpr(expr, defs, 0)
	if err != nil {
		t.Fatalf("parse C #define %s (%q): %v", name, expr, err)
	}
	return v
}

func wave3MergeDefs(sources ...string) map[string]string {
	merged := make(map[string]string)
	for _, src := range sources {
		for k, v := range wave3ParseCDefinesRaw(src) {
			merged[k] = v
		}
	}
	return merged
}

func wave3ParseCEnum(t *testing.T, src, enumName string, defs map[string]string) map[string]uint64 {
	t.Helper()
	clean := wave3StripCComments(src)
	re := regexp.MustCompile(`enum\s+` + regexp.QuoteMeta(enumName) + `\s*\{([^}]*)\}`)
	m := re.FindStringSubmatch(clean)
	if m == nil {
		t.Fatalf("missing C enum %s", enumName)
	}
	res := make(map[string]uint64)
	var nextVal uint64
	for _, rawItem := range strings.Split(m[1], ",") {
		item := strings.TrimSpace(rawItem)
		if item == "" {
			continue
		}
		if eq := strings.IndexByte(item, '='); eq >= 0 {
			k := strings.TrimSpace(item[:eq])
			vExpr := strings.TrimSpace(item[eq+1:])
			v, err := wave3EvalCExpr(vExpr, defs, 0)
			if err != nil {
				t.Fatalf("enum %s.%s (%q): %v", enumName, k, vExpr, err)
			}
			res[k] = v
			nextVal = v + 1
		} else {
			res[item] = nextVal
			nextVal++
		}
	}
	return res
}

func wave3ParseStaticAssertOffsets(t *testing.T, src, structName string, defs map[string]string) map[string]uint64 {
	t.Helper()
	clean := wave3StripCComments(src)
	out := make(map[string]uint64)
	for _, m := range reCStructOff.FindAllStringSubmatch(clean, -1) {
		if m[1] != structName {
			continue
		}
		v, err := wave3EvalCExpr(m[3], defs, 0)
		if err != nil {
			t.Fatalf("_Static_assert offsetof(%s, %s) == %q: %v", structName, m[2], m[3], err)
		}
		out[m[2]] = v
	}
	return out
}

func wave3ParseStaticAssertSizeof(t *testing.T, src, typeName string, defs map[string]string) uint64 {
	t.Helper()
	clean := wave3StripCComments(src)
	for _, m := range reCSizeof.FindAllStringSubmatch(clean, -1) {
		if m[1] == typeName {
			v, err := wave3EvalCExpr(m[2], defs, 0)
			if err != nil {
				t.Fatalf("_Static_assert sizeof(%s) == %q: %v", typeName, m[2], err)
			}
			return v
		}
	}
	t.Fatalf("missing _Static_assert(sizeof(%s) == ...)", typeName)
	return 0
}

func wave3RequireKeyU64(t *testing.T, m map[string]uint64, kind, key string) uint64 {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("missing parsed C %s %q", kind, key)
	}
	return v
}

func wave3ParseCUintArray(t *testing.T, src, varName string, defs map[string]string) []uint64 {
	t.Helper()
	clean := wave3StripCComments(src)
	re := regexp.MustCompile(regexp.QuoteMeta(varName) + `\s*\[\s*[^\]]+\s*\]\s*=\s*\{([^}]*)\}`)
	m := re.FindStringSubmatch(clean)
	if m == nil {
		t.Fatalf("missing C array initializer %s[...]", varName)
	}
	var vals []uint64
	for _, tok := range strings.Split(m[1], ",") {
		s := strings.TrimSpace(tok)
		if s == "" {
			continue
		}
		v, err := wave3EvalCExpr(s, defs, 0)
		if err != nil {
			t.Fatalf("parse %s element %q: %v", varName, s, err)
		}
		vals = append(vals, v)
	}
	return vals
}

// ============================================================================
// 1. Diag v4, Boot Info, OTA Path & USB Debug Control Parity
// ============================================================================

func TestWave3DiagV4AndBootInfoCParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	prbH := wave3ReadFirmwareFile(t, "nknprobe_abi.h")
	stubC := wave3ReadFirmwareFile(t, "ml_stub.c")
	defs := wave3MergeDefs(modH, prbH)

	// Verify NKNMOD diag v1..v4 VAs, magics, sizes, and 512+64=576 B boot-info tail.
	diagVA := wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_VA")
	diagV2VA := wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_V2_VA")
	diagV3VA := wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_V3_VA")
	diagV4VA := wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_V4_VA")
	diagPA := wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_PA")
	dmaDelta := wave3RequireDefineU64(t, defs, "Z8_312_DMA_VA_DELTA")
	diagTotalSize := wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_TOTAL_SIZE")
	bootInfoVA := wave3RequireDefineU64(t, defs, "NKNMOD_BOOT_INFO_VA")
	bootInfoPA := wave3RequireDefineU64(t, defs, "NKNMOD_BOOT_INFO_PA")
	bootInfoMagic := wave3RequireDefineU64(t, defs, "NKNMOD_BOOT_INFO_MAGIC")
	otaTrampVA := wave3RequireDefineU64(t, defs, "NKNMOD_OTA_TRAMP_VA")
	otaStackVA := wave3RequireDefineU64(t, defs, "NKNMOD_OTA_STACK_VA")
	otaPathVA := wave3RequireDefineU64(t, defs, "NKNMOD_OTA_PATH_VA")
	otaPathCap := wave3RequireDefineU64(t, defs, "NKNMOD_OTA_PATH_CAP")

	if diagVA != NKNModDiagVA {
		t.Fatalf("NKNMOD_DIAG_VA C=0x%016x != Go NKNModDiagVA=0x%016x", diagVA, NKNModDiagVA)
	}
	if dmaDelta != z8AliasVADelta || diagPA+dmaDelta != diagVA {
		t.Fatalf("diag PA->VA delta mismatch: pa=0x%x delta=0x%x va=0x%x go_delta=0x%x", diagPA, dmaDelta, diagVA, z8AliasVADelta)
	}
	if diagV2VA-diagVA != 0x80 || diagV3VA-diagVA != 0x100 || diagV4VA-diagVA != 0x180 {
		t.Fatalf("diag v1..v4 VAs not 128B contiguous: v1=0x%x v2=0x%x v3=0x%x v4=0x%x", diagVA, diagV2VA, diagV3VA, diagV4VA)
	}

	diagV1Size := wave3ParseStaticAssertSizeof(t, modH, "nknmod_diag_t", defs)
	diagV2Size := wave3ParseStaticAssertSizeof(t, modH, "nknmod_diag_v2_t", defs)
	diagV3Size := wave3ParseStaticAssertSizeof(t, modH, "nknmod_diag_v3_t", defs)
	diagV4Size := wave3ParseStaticAssertSizeof(t, modH, "nknmod_diag_v4_t", defs)
	bootInfoSize := wave3ParseStaticAssertSizeof(t, modH, "nknmod_boot_info_t", defs)

	if diagV1Size != uint64(NKNModDiagSize) || diagV2Size != 128 || diagV3Size != 128 || diagV4Size != 128 {
		t.Fatalf("diag struct sizes mismatch: v1=%d v2=%d v3=%d v4=%d (Go NKNModDiagSize=%d)",
			diagV1Size, diagV2Size, diagV3Size, diagV4Size, NKNModDiagSize)
	}
	if diagTotalSize != 512 {
		t.Fatalf("NKNMOD_DIAG_TOTAL_SIZE=%d, want 512 (4 x 128 B)", diagTotalSize)
	}
	if bootInfoSize != 64 || diagTotalSize+bootInfoSize != 576 {
		t.Fatalf("diag+boot_info span=%d+%d=%d, want 512+64=576", diagTotalSize, bootInfoSize, diagTotalSize+bootInfoSize)
	}
	if !strings.Contains(stubC, "NKNMOD_DIAG_TOTAL_SIZE + 64u") {
		t.Fatal("ml_stub.c missing 576 B (NKNMOD_DIAG_TOTAL_SIZE + 64u) diag+boot_info clear/flush")
	}
	if bootInfoVA != diagVA+0x200 || bootInfoVA != 0x0000000E0FFF0200 {
		t.Fatalf("NKNMOD_BOOT_INFO_VA=0x%016x, want 0x0000000E0FFF0200", bootInfoVA)
	}
	if bootInfoPA != diagPA+0x200 || bootInfoPA+dmaDelta != bootInfoVA {
		t.Fatalf("NKNMOD_BOOT_INFO_PA=0x%016x inconsistent with VA=0x%016x", bootInfoPA, bootInfoVA)
	}
	if bootInfoMagic != 0x464E424E || formatMagicASCII(uint32(bootInfoMagic)) != "NBNF" {
		t.Fatalf("NKNMOD_BOOT_INFO_MAGIC=0x%08x (%q), want 0x464E424E (\"NBNF\")", bootInfoMagic, formatMagicASCII(uint32(bootInfoMagic)))
	}
	bootInfoOffs := wave3ParseStaticAssertOffsets(t, modH, "nknmod_boot_info_t", defs)
	if bootInfoOffs["loaded_path"] != 0x10 {
		t.Fatalf("nknmod_boot_info_t.loaded_path offset=0x%x, want 0x10", bootInfoOffs["loaded_path"])
	}

	if otaTrampVA != 0x00000000409F2000 || otaPathVA != 0x0000000E0FFF2F10 || otaPathCap != 64 {
		t.Fatalf("OTA path constants mismatch: tramp=0x%x path=0x%x cap=%d", otaTrampVA, otaPathVA, otaPathCap)
	}
	if otaStackVA+16 > otaPathVA {
		t.Fatalf("NKNMOD_OTA_STACK_VA (0x%x + 16) overlaps NKNMOD_OTA_PATH_VA (0x%x)", otaStackVA, otaPathVA)
	}

	// Verify diag v1..v4 magics match Go live_ctx.go & cmos_probe.go.
	diagMagic := uint32(wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_MAGIC"))
	diagV2Magic := uint32(wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_V2_MAGIC"))
	diagV3Magic := uint32(wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_V3_MAGIC"))
	diagV4Magic := uint32(wave3RequireDefineU64(t, defs, "NKNMOD_DIAG_V4_MAGIC"))
	if diagMagic != NKNModDiagMagic || diagV2Magic != nknDiagV2Magic ||
		diagV3Magic != nknDiagV3Magic || diagV4Magic != nknDiagV4Magic {
		t.Fatalf("diag magic C/Go mismatch: v1=0x%08x/0x%08x v2=0x%08x/0x%08x v3=0x%08x/0x%08x v4=0x%08x/0x%08x",
			diagMagic, NKNModDiagMagic, diagV2Magic, nknDiagV2Magic, diagV3Magic, nknDiagV3Magic, diagV4Magic, nknDiagV4Magic)
	}
	if diagV4Magic != 0x34444D4E || formatMagicASCII(diagV4Magic) != "NMD4" {
		t.Fatalf("NKNMOD_DIAG_V4_MAGIC=0x%08x (%q), want 0x34444D4E (\"NMD4\")", diagV4Magic, formatMagicASCII(diagV4Magic))
	}

	// Verify nknmod_diag_v4_t osd_guard_rearms (+0x78) and osd_guard_last_mask (+0x7C).
	v4Offs := wave3ParseStaticAssertOffsets(t, modH, "nknmod_diag_v4_t", defs)
	if v4Offs["osd_guard_rearms"] != 0x78 {
		t.Fatalf("nknmod_diag_v4_t.osd_guard_rearms offset=0x%x, want 0x78", v4Offs["osd_guard_rearms"])
	}
	if v4Offs["osd_guard_last_mask"] != 0x7C {
		t.Fatalf("nknmod_diag_v4_t.osd_guard_last_mask offset=0x%x, want 0x7C", v4Offs["osd_guard_last_mask"])
	}

	// Verify nknprobe_health_t.osd_guard_rearms (+0x94) mirrors DIAG_V4 + 0x78 and matches Go HealthReport codec.
	hlthOffs := wave3ParseStaticAssertOffsets(t, prbH, "nknprobe_health_t", defs)
	if hlthOffs["osd_guard_rearms"] != 0x94 {
		t.Fatalf("nknprobe_health_t.osd_guard_rearms offset=0x%x, want 0x94", hlthOffs["osd_guard_rearms"])
	}
	if uint32(wave3RequireDefineU64(t, defs, "NKNPRB_HEALTH_MAGIC")) != NKNHealthMagic ||
		wave3ParseStaticAssertSizeof(t, prbH, "nknprobe_health_t", defs) != uint64(NKNHealthSize) {
		t.Fatal("nknprobe_health_t magic/size C-Go mismatch")
	}
	hWire := EncodeHealthReport(&HealthReport{
		OSDGuardRearms: 0x00001234,
		StubBuild:      "261218A",
		ModBuild:       "261218B",
		ProbeBuild:     "261218C",
	})
	if got := binary.LittleEndian.Uint32(hWire[hlthOffs["osd_guard_rearms"] : hlthOffs["osd_guard_rearms"]+4]); got != 0x00001234 {
		t.Fatalf("HealthReport wire OSDGuardRearms @ +0x%x = 0x%x, want 0x1234", hlthOffs["osd_guard_rearms"], got)
	}
	hDec, err := DecodeHealthReport(hWire)
	if err != nil || hDec.OSDGuardRearms != 0x00001234 || hDec.ModBuild != "261218B" {
		t.Fatalf("DecodeHealthReport mismatch: dec=%+v err=%v", hDec, err)
	}

	// Verify Go live_ctx DIAG_V1_V4 decoder against exact C diag v1..v4 + osd_guard offsets.
	diagBuf := make([]byte, diagTotalSize)
	le := binary.LittleEndian
	le.PutUint32(diagBuf[0x00:], diagMagic)
	le.PutUint32(diagBuf[0x04:], 1)
	le.PutUint32(diagBuf[0x08:], 9)
	le.PutUint32(diagBuf[0x1C:], uint32('B'))
	le.PutUint32(diagBuf[0x4C:], NKNModReadyToken)
	le.PutUint32(diagBuf[0x74:], 777)
	le.PutUint32(diagBuf[0x80:], diagV2Magic)
	le.PutUint32(diagBuf[0x80+0x0C:], 14)
	le.PutUint32(diagBuf[0x100:], diagV3Magic)
	le.PutUint32(diagBuf[0x100+0x18:], 3)
	le.PutUint32(diagBuf[0x180:], diagV4Magic)
	le.PutUint32(diagBuf[0x180+0x04:], 1)
	le.PutUint32(diagBuf[0x180+0x1C:], 9)
	copy(diagBuf[0x180+0x40:], "261218A")
	copy(diagBuf[0x180+0x50:], "261218B")
	copy(diagBuf[0x180+0x60:], "261218C")
	le.PutUint32(diagBuf[0x180+v4Offs["osd_guard_rearms"]:], 17)
	le.PutUint32(diagBuf[0x180+v4Offs["osd_guard_last_mask"]:], 0x2B)

	sec := &LiveCtxSection{Tag: NKLCTagDiagV1V4, RawData: diagBuf}
	decodeSectionDiagV1V4(sec)
	decDiag, ok := sec.Decoded.(*LiveCtxDiagV1V4)
	if !ok || decDiag.V1 == nil || !decDiag.V2Valid || !decDiag.V3Valid || !decDiag.V4Valid {
		t.Fatalf("decodeSectionDiagV1V4 failed: %+v", sec.Decoded)
	}
	if decDiag.SwHookActive != 1 || decDiag.HERawHits != 9 ||
		decDiag.StubBuild != "261218A" || decDiag.ModBuild != "261218B" || decDiag.ProbeBuild != "261218C" {
		t.Fatalf("decodeSectionDiagV1V4 v4 fields mismatch: %+v", decDiag)
	}

	// Verify internal/z8/usb_debug.go CMD 29..33 & nkn_mod_ctl_state_t C-header parity.
	cmdEnum := wave3ParseCEnum(t, prbH, "nknprobe_cmd", defs)
	cmdChecks := []struct {
		cName string
		goVal uint32
	}{
		{"NKNPRB_CMD_MOD_CTL", NKNPrbCmdModCtl},
		{"NKNPRB_CMD_FS_LIST", NKNPrbCmdFSList},
		{"NKNPRB_CMD_FS_READ", NKNPrbCmdFSRead},
		{"NKNPRB_CMD_FS_WRITE", NKNPrbCmdFSWrite},
		{"NKNPRB_CMD_FS_UNLINK", NKNPrbCmdFSUnlink},
	}
	for _, cc := range cmdChecks {
		if got := uint32(wave3RequireKeyU64(t, cmdEnum, "nknprobe_cmd", cc.cName)); got != cc.goVal {
			t.Fatalf("%s C=%d != Go=%d", cc.cName, got, cc.goVal)
		}
	}
	if uint32(wave3RequireDefineU64(t, defs, "NKNMCTL_MAGIC")) != NKNMCtlMagic ||
		uint16(wave3RequireDefineU64(t, defs, "NKNMCTL_VERSION")) != NKNMCtlVersion ||
		uint32(wave3RequireDefineU64(t, defs, "NKNMCTL_STATE_SIZE")) != NKNMCtlStateSize ||
		int(wave3RequireDefineU64(t, defs, "NKNMCTL_MAX_BATCH")) != NKNMCtlMaxBatch ||
		int(wave3RequireDefineU64(t, defs, "NKNC_BODY_CAP")) != NKNMCtlCfgCap ||
		int(wave3RequireDefineU64(t, defs, "NKNC_BODY_LEN")) != NKNMCtlKeyCount {
		t.Fatal("usb_debug.go NKNMCTL_* constant mismatch vs nknprobe_abi.h")
	}
	mctlOffs := wave3ParseStaticAssertOffsets(t, prbH, "nkn_mod_ctl_state_t", defs)
	if mctlOffs["cfg"] != 0x2C || mctlOffs["og_active_mask"] != 0x5C ||
		mctlOffs["osd_fb_va"] != 0x90 || mctlOffs["status_msg"] != 0xB0 {
		t.Fatalf("nkn_mod_ctl_state_t C offsets unexpected: %+v", mctlOffs)
	}
	var sampleCfg [48]byte
	sampleCfg[0] = 2
	sampleCfg[47] = 13
	mctlWire := EncodeModCtlState(&ModCtlState{
		BuildTag:     "261218W",
		Cfg:          sampleCfg,
		OGActiveMask: 0x15,
		OSDFBVA:      0x0000000E10A80000,
		StatusMsg:    "WAVE3_OK",
	})
	if mctlWire[mctlOffs["cfg"]] != 2 || mctlWire[mctlOffs["cfg"]+47] != 13 ||
		le.Uint32(mctlWire[mctlOffs["og_active_mask"]:]) != 0x15 ||
		le.Uint64(mctlWire[mctlOffs["osd_fb_va"]:]) != 0x0000000E10A80000 ||
		decodeCStrASCII(mctlWire[mctlOffs["status_msg"]:]) != "WAVE3_OK" {
		t.Fatal("EncodeModCtlState wire layout diverges from nknprobe_abi.h _Static_assert offsets")
	}
	if decMctl, derr := DecodeModCtlState(mctlWire); derr != nil ||
		decMctl.OSDFBVA != 0x0000000E10A80000 || decMctl.Cfg[47] != 13 || decMctl.StatusMsg != "WAVE3_OK" {
		t.Fatalf("DecodeModCtlState round-trip failed: dec=%+v err=%v", decMctl, derr)
	}
	if uint32(wave3RequireDefineU64(t, defs, "NKNPRB_FSLIST_MAGIC")) != NKNPrbFSListMagic ||
		wave3ParseStaticAssertSizeof(t, prbH, "nknprb_fs_list_hdr_t", defs) != uint64(NKNPrbFSListHdrSize) ||
		wave3ParseStaticAssertSizeof(t, prbH, "nknprb_fs_ent_t", defs) != uint64(NKNPrbFSEntrySize) ||
		wave3ParseStaticAssertSizeof(t, prbH, "nknprb_fs_read_resp_t", defs) != uint64(NKNPrbFSReadRespSize) {
		t.Fatal("usb_debug.go FS bridge wire sizes/magic mismatch vs nknprobe_abi.h")
	}
}

// ============================================================================
// 2. NKX2 TLV Tags & NKNBOOT.CFG C-Header Parity + Full Round-Trip
// ============================================================================

func TestWave3NKX2AndNKNBootCParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	prbH := wave3ReadFirmwareFile(t, "nknprobe_abi.h")
	cfgH := wave3ReadFirmwareFile(t, "mod_cfg.h")
	gyroH := wave3ReadFirmwareFile(t, "mod_gyro.h")
	defs := wave3MergeDefs(modH, prbH, cfgH, gyroH)

	// 2A. Verify NKNC & NKX2 container constants.
	if uint32(wave3RequireDefineU64(t, defs, "NKNC_MAGIC")) != NKNCMagic ||
		uint16(wave3RequireDefineU64(t, defs, "NKNC_VERSION")) != NKNCVersion ||
		uint32(wave3RequireDefineU64(t, defs, "NKNC_HDR_SIZE")) != NKNCHdrSize ||
		uint16(wave3RequireDefineU64(t, defs, "NKNC_BODY_MIN_LEN")) != NKNCLegacyBodyLen ||
		uint16(wave3RequireDefineU64(t, defs, "NKNC_BODY_LEN")) != NKNCV2BodyLen ||
		uint16(wave3RequireDefineU64(t, defs, "NKNC_BODY_CAP")) != NKNCBodyCap ||
		int(wave3RequireDefineU64(t, defs, "NKNC_KEY_DISARMED")) != NKNCKeyDisarmed ||
		int(wave3RequireDefineU64(t, defs, "NKNC_KEY_NEF_ENUM_V2")) != NKNCKeyNEFEnumV2 ||
		int(wave3RequireDefineU64(t, defs, "NKNC_KEY_MF_PDAF_DOTS")) != NKNCKeyMFPDAFDots ||
		int(wave3RequireDefineU64(t, defs, "NKNC_KEY_LENS_HUD_FIELDS")) != NKNCKeyLensHUDFields {
		t.Fatal("NKNC_* constants mismatch between nknprobe_abi.h and Go")
	}
	if uint32(wave3RequireDefineU64(t, defs, "NKX2_MAGIC")) != NKX2Magic ||
		uint16(wave3RequireDefineU64(t, defs, "NKX2_VERSION")) != NKX2Version ||
		int(wave3RequireDefineU64(t, defs, "NKX2_HDR_SIZE")) != NKX2HdrSize ||
		int(wave3RequireDefineU64(t, defs, "NKX2_MAX_TLV_BYTES")) != NKX2MaxTLVBytes ||
		int(wave3RequireDefineU64(t, defs, "NKX2_MAX_FILE_SIZE")) != NKX2MaxFileSize ||
		int(wave3RequireDefineU64(t, defs, "NKN_CFG_UNK_TLV_CAP")) != NKX2UnkTLVCap ||
		int(wave3RequireDefineU64(t, defs, "NKN_PROF_MAX_SLOTS")) != NKNProfMaxSlots ||
		int(wave3RequireDefineU64(t, defs, "NKN_PROF_MAX_CUSTOM")) != NKNProfMaxCustom ||
		uint8(wave3RequireDefineU64(t, defs, "NKN_PROF_SLOT_CUSTOM")) != NKNProfSlotCustom {
		t.Fatal("NKX2_* / mod_cfg.h constants mismatch between C headers and nknc_v2.go")
	}
	if sz := wave3ParseStaticAssertSizeof(t, cfgH, "nkn_cfg_ext_t", defs); sz != 704 {
		t.Fatalf("sizeof(nkn_cfg_ext_t)=%d, want 704", sz)
	}
	cfgExtOffs := wave3ParseStaticAssertOffsets(t, cfgH, "nkn_cfg_ext_t", defs)
	if cfgExtOffs["dbg_meta_disable_mask"] != 19 || cfgExtOffs["my_menu_tlv"] != 604 || cfgExtOffs["focus_shift_tlv"] != 676 {
		t.Fatalf("nkn_cfg_ext_t Wave-4 offsets unexpected: %+v", cfgExtOffs)
	}
	if uint16(wave3RequireDefineU64(t, defs, "NKX2_TAG_MY_MENU")) != NKX2TagMyMenu ||
		uint16(wave3RequireDefineU64(t, defs, "NKX2_TAG_FOCUS_SHIFT")) != NKX2TagFocusShift ||
		uint16(wave3RequireDefineU64(t, defs, "NKX2_TAG_META_DISABLE")) != NKX2TagMetaDisable {
		t.Fatalf("Wave-4 NKX2_TAG_MY_MENU / NKX2_TAG_FOCUS_SHIFT / NKX2_TAG_META_DISABLE mismatch vs mod_cfg.h")
	}

	// Exhaustive check of ALL NKX2_TAG_* definitions in nknprobe_abi.h.
	wantNKX2Tags := map[string]uint16{
		"NKX2_TAG_PROFILE_NAME":     NKX2TagProfileName,
		"NKX2_TAG_ACTIVE_PROF":      NKX2TagActiveProf,
		"NKX2_TAG_ACTIVE_PROF_FILE": NKX2TagActiveProfFile,
		"NKX2_TAG_ACTIVE_PROF_CRC":  NKX2TagActiveProfCRC,
		"NKX2_TAG_LUT_NAME_HASH":    NKX2TagLUTNameHash,
		"NKX2_TAG_VLOG_NAME_HASH":   NKX2TagVLogNameHash,
		"NKX2_TAG_WAV_NAME_HASH":    NKX2TagWAVNameHash,
		"NKX2_TAG_UI_LANG":          NKX2TagUILang,
		"NKX2_TAG_AF_MODELS":        NKX2TagAFModels,
		"NKX2_TAG_GYRO_CFG":         NKX2TagGyroCfg,
	}
	prbDefs := wave3ParseCDefinesRaw(prbH)
	cTagCount := 0
	for k := range prbDefs {
		if strings.HasPrefix(k, "NKX2_TAG_") {
			cTagCount++
			goVal, ok := wantNKX2Tags[k]
			if !ok {
				t.Fatalf("unmapped C define %s in nknprobe_abi.h — update Go nknc_v2.go & parity test", k)
			}
			cVal := uint16(wave3RequireDefineU64(t, defs, k))
			if cVal != goVal {
				t.Fatalf("%s C=0x%04x != Go=0x%04x", k, cVal, goVal)
			}
		}
	}
	if cTagCount != len(wantNKX2Tags) {
		t.Fatalf("parsed %d NKX2_TAG_* defines in nknprobe_abi.h, expected %d", cTagCount, len(wantNKX2Tags))
	}
	if NKX2TagGyroCfg != 0x0012 || NKX2TagUILang != 0x0010 || NKX2TagAFModels != 0x0011 || NKX2TagActiveProf != 0x0002 {
		t.Fatalf("unexpected key NKX2 tag values: gyro=0x%04x lang=0x%04x af=0x%04x active=0x%04x",
			NKX2TagGyroCfg, NKX2TagUILang, NKX2TagAFModels, NKX2TagActiveProf)
	}

	// Gyro mode enum parity with mod_gyro.h.
	gyroModes := wave3ParseCEnum(t, gyroH, "mod_gyro_mode", defs)
	if uint8(wave3RequireKeyU64(t, gyroModes, "mod_gyro_mode", "GYRO_MODE_OFF")) != NKX2GyroModeOff ||
		uint8(wave3RequireKeyU64(t, gyroModes, "mod_gyro_mode", "GYRO_MODE_VIDEO")) != NKX2GyroModeVideo ||
		uint8(wave3RequireKeyU64(t, gyroModes, "mod_gyro_mode", "GYRO_MODE_STILL_PRE")) != NKX2GyroModeStillPre ||
		uint8(wave3RequireKeyU64(t, gyroModes, "mod_gyro_mode", "GYRO_MODE_ALL")) != NKX2GyroModeAll {
		t.Fatalf("mod_gyro_mode C/Go mismatch: %+v", gyroModes)
	}

	// 2B. Verify NKNBOOT_* constants & enum nknboot_order from nknmod_abi.h.
	if uint32(wave3RequireDefineU64(t, defs, "NKNBOOT_MAGIC")) != NKNBootMagic ||
		uint16(wave3RequireDefineU64(t, defs, "NKNBOOT_VERSION")) != NKNBootVersion ||
		int(wave3RequireDefineU64(t, defs, "NKNBOOT_SIZE")) != NKNBootSize ||
		int(wave3RequireDefineU64(t, defs, "NKNBOOT_CUSTOM_PATH_CAP")) != NKNBootCustomPathCap {
		t.Fatal("NKNBOOT_* constants mismatch between nknmod_abi.h and nknc_v2.go")
	}
	bootOffs := wave3ParseStaticAssertOffsets(t, modH, "nknboot_cfg_t", defs)
	if wave3RequireKeyU64(t, bootOffs, "nknboot_cfg_t offset", "crc32") != NKNBootCRCLen ||
		wave3ParseStaticAssertSizeof(t, modH, "nknboot_cfg_t", defs) != NKNBootSize {
		t.Fatalf("nknboot_cfg_t layout mismatch: crc32_off=%d", bootOffs["crc32"])
	}
	bootOrderEnum := wave3ParseCEnum(t, modH, "nknboot_order", defs)
	if NKNBootOrder(wave3RequireKeyU64(t, bootOrderEnum, "nknboot_order", "NKNBOOT_SD_FIRST")) != NKNBootSDFirst ||
		NKNBootOrder(wave3RequireKeyU64(t, bootOrderEnum, "nknboot_order", "NKNBOOT_CFE_FIRST")) != NKNBootCFEFirst ||
		NKNBootOrder(wave3RequireKeyU64(t, bootOrderEnum, "nknboot_order", "NKNBOOT_SD_ONLY")) != NKNBootSDOnly ||
		NKNBootOrder(wave3RequireKeyU64(t, bootOrderEnum, "nknboot_order", "NKNBOOT_CFE_ONLY")) != NKNBootCFEOnly ||
		NKNBootOrder(wave3RequireKeyU64(t, bootOrderEnum, "nknboot_order", "NKNBOOT_ORDER_CNT")) != NKNBootOrderCount {
		t.Fatalf("enum nknboot_order C/Go mismatch: %+v", bootOrderEnum)
	}

	// 2C. Full NKNC + NKX2 round-trip (Gyro, UI Lang, AF Models, Active Prof, unknown future TLVs).
	for _, lang := range []struct {
		code uint8
		name string
	}{
		{NKX2UILangEN, "en"},
		{NKX2UILangJA, "ja"},
		{NKX2UILangZH, "zh"},
	} {
		orig := &NKNCV2File{}
		orig.Body[0] = 3
		orig.Body[7] = 4
		orig.Body[NKNCKeyDisarmed] = 0
		orig.Body[NKNCKeyNEFEnumV2] = 1
		orig.Body[NKNCKeyMFPDAFDots] = 2
		orig.Body[NKNCKeyLensHUDFields] = 11
		orig.Ext = NKNCExt{
			ProfileName:    "WAVE3_PARITY",
			ActiveProfID:   5,
			HUDProfPill:    true,
			UILang:         lang.code,
			ActiveProfFile: "P5.CFG",
			ActiveProfCRC:  0x13579BDF,
			LUTNameHash:    0x2468ACE0,
			VLogNameHash:   0x31415926,
			WAVNameHash:    0x27182818,
			AFModels:       [8]uint32{1, 0xAAAA0001, 0xAAAA0002, 0xAAAA0003, 0, 0xAAAA0005, 0xAAAA0006, 0xAAAA0007},
			GyroMode:       NKX2GyroModeAll,
			GyroIBISComp:   1,
			GyroFlags:      0x07,
			UnknownTLVs: []NKX2TLV{
				{Tag: 0x0099, Value: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
				{Tag: 0x4242, Value: []byte("FUTURE_TLV")},
			},
		}

		wire1, err := EncodeNKNCFile(orig)
		if err != nil {
			t.Fatalf("EncodeNKNCFile(lang=%s): %v", lang.name, err)
		}
		if len(wire1) <= NKNCV2BaseSize+NKX2HdrSize || len(wire1) > NKX2MaxFileSize {
			t.Fatalf("unexpected encoded NKNC+NKX2 size %d", len(wire1))
		}
		dec, err := ParseNKNCFile(wire1)
		if err != nil {
			t.Fatalf("ParseNKNCFile(lang=%s): %v", lang.name, err)
		}
		if !dec.HasNKX2 || !dec.NKX2Valid || dec.NKX2Error != "" {
			t.Fatalf("NKX2 decode invalid: has=%v valid=%v err=%q", dec.HasNKX2, dec.NKX2Valid, dec.NKX2Error)
		}
		if dec.Body != orig.Body ||
			dec.Ext.ProfileName != orig.Ext.ProfileName ||
			dec.Ext.ActiveProfID != orig.Ext.ActiveProfID ||
			dec.Ext.HUDProfPill != orig.Ext.HUDProfPill ||
			dec.Ext.UILang != lang.code || dec.Ext.UILangName != lang.name ||
			dec.Ext.ActiveProfFile != orig.Ext.ActiveProfFile ||
			dec.Ext.ActiveProfCRC != orig.Ext.ActiveProfCRC ||
			dec.Ext.LUTNameHash != orig.Ext.LUTNameHash ||
			dec.Ext.VLogNameHash != orig.Ext.VLogNameHash ||
			dec.Ext.WAVNameHash != orig.Ext.WAVNameHash ||
			dec.Ext.AFModels != orig.Ext.AFModels ||
			dec.Ext.GyroMode != orig.Ext.GyroMode ||
			dec.Ext.GyroIBISComp != orig.Ext.GyroIBISComp ||
			dec.Ext.GyroFlags != orig.Ext.GyroFlags {
			t.Fatalf("NKNC+NKX2 round-trip field mismatch for lang=%s: got=%+v", lang.name, dec.Ext)
		}
		if len(dec.Ext.UnknownTLVs) != 2 ||
			dec.Ext.UnknownTLVs[0].Tag != 0x0099 || !bytes.Equal(dec.Ext.UnknownTLVs[0].Value, []byte{0xDE, 0xAD, 0xBE, 0xEF}) ||
			dec.Ext.UnknownTLVs[1].Tag != 0x4242 || string(dec.Ext.UnknownTLVs[1].Value) != "FUTURE_TLV" {
			t.Fatalf("unknown future TLVs not preserved verbatim: %+v", dec.Ext.UnknownTLVs)
		}
		// Re-encoding decoded struct must be bit-for-bit identical.
		wire2, err := EncodeNKNCFile(dec)
		if err != nil || !bytes.Equal(wire1, wire2) {
			t.Fatalf("NKNC+NKX2 re-encode not bit-identical (lang=%s, err=%v)", lang.name, err)
		}

		// Corrupting NKX2 payload isolates trailer while preserving valid v1 body.
		badNKX2 := append([]byte(nil), wire1...)
		badNKX2[len(badNKX2)-1] ^= 0x5A
		iso, err := ParseNKNCFile(badNKX2)
		if err != nil {
			t.Fatalf("corrupt NKX2 trailer should isolate cleanly, got err=%v", err)
		}
		if !iso.HasNKX2 || iso.NKX2Valid || iso.Body != orig.Body {
			t.Fatalf("corrupt NKX2 isolation failed: has=%v valid=%v", iso.HasNKX2, iso.NKX2Valid)
		}
		// Corrupting the v1 body must fail hard on v1 CRC-32.
		badV1 := append([]byte(nil), wire1...)
		badV1[0x10] ^= 0xFF
		if _, err := ParseNKNCFile(badV1); err == nil {
			t.Fatalf("expected hard error on v1 body CRC tamper (lang=%s)", lang.name)
		}
	}

	// Reject malformed NKNBOOT custom paths matching ml_stub.c:valid_custom_path().
	for _, badPath := range []string{`C:\NKNMOD.BIN`, `A:\..\EVIL.BIN`, `A:\BAD/PATH.BIN`, `A:\TRAIL\`, `A:\12345678901234567890123456789`} {
		if _, err := EncodeNKNBootCfg(&NKNBootCfg{BootOrder: NKNBootSDFirst, CustomPath: badPath}); err == nil {
			t.Fatalf("EncodeNKNBootCfg should reject invalid custom_path %q", badPath)
		}
	}

	// 2D. Full NKNBOOT.CFG round-trip across all 4 boot orders + custom path + CRC-32 tamper detection.
	orderCases := []struct {
		token      string
		order      NKNBootOrder
		customPath string
		seq        uint32
	}{
		{"sd-first", NKNBootSDFirst, "", 1},
		{"cfe-first", NKNBootCFEFirst, `A:\NKNMOD\CANARY.BIN`, 42},
		{"sd-only", NKNBootSDOnly, `B:\NKNMOD\NIGHT.BIN`, 99},
		{"cfe-only", NKNBootCFEOnly, `A:\ALTMOD.BIN`, 1024},
	}
	for _, tc := range orderCases {
		parsedOrd, err := ParseNKNBootOrder(tc.token)
		if err != nil || parsedOrd != tc.order {
			t.Fatalf("ParseNKNBootOrder(%q) = %v, %v (want %v)", tc.token, parsedOrd, err, tc.order)
		}
		raw, err := EncodeNKNBootCfg(&NKNBootCfg{
			BootOrder:  tc.order,
			Flags:      0x03,
			Seq:        tc.seq,
			CustomPath: tc.customPath,
		})
		if err != nil {
			t.Fatalf("EncodeNKNBootCfg(%s): %v", tc.token, err)
		}
		if len(raw) != NKNBootSize {
			t.Fatalf("NKNBOOT.CFG len=%d, want %d", len(raw), NKNBootSize)
		}
		if binary.LittleEndian.Uint32(raw[0x3C:0x40]) != crc32.ChecksumIEEE(raw[:NKNBootCRCLen]) {
			t.Fatalf("NKNBOOT.CFG(%s) stored CRC-32 mismatch", tc.token)
		}
		got, err := ParseNKNBootCfg(raw)
		if err != nil {
			t.Fatalf("ParseNKNBootCfg(%s): %v", tc.token, err)
		}
		if got.BootOrder != tc.order || got.BootOrderName != tc.token ||
			got.Seq != tc.seq || got.Flags != 0x03 || got.CustomPath != tc.customPath {
			t.Fatalf("NKNBOOT.CFG(%s) round-trip mismatch: %+v", tc.token, got)
		}
		// Tampering any byte across header, boot_order, seq, custom_path, reserved, or crc32 must fail CRC check.
		for _, off := range []int{0x06, 0x08, 0x0C, 0x2C, 0x3C} {
			tampered := append([]byte(nil), raw...)
			tampered[off] ^= 0x01
			if off == 0x06 && tampered[off] >= byte(NKNBootOrderCount) {
				tampered[off] = byte((tc.order + 1) % NKNBootOrderCount)
			}
			if _, terr := ParseNKNBootCfg(tampered); terr == nil {
				t.Fatalf("ParseNKNBootCfg(%s) failed to reject tamper at offset 0x%02x", tc.token, off)
			}
		}
	}
}

// ============================================================================
// 3. NKNEXT v1.1 ("NKNX") ABI, Host Caps (0..13), Arena & Verifier Parity
// ============================================================================

func TestWave3NKNExtV11CParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	extH := wave3ReadFirmwareFile(t, "nkn_ext_abi.h")
	hdrH := wave3ReadFirmwareFile(t, "ext_cevahdr.h")
	defs := wave3MergeDefs(modH, extH, hdrH)

	// Arena & header constants parity.
	if wave3RequireDefineU64(t, defs, "NKNEXT_EXEC_VA") != 0x40990000 || NKNExtExecVA != 0x40990000 {
		t.Fatalf("NKNEXT_EXEC_VA mismatch: C=0x%x Go=0x%x", wave3RequireDefineU64(t, defs, "NKNEXT_EXEC_VA"), NKNExtExecVA)
	}
	if wave3RequireDefineU64(t, defs, "NKNEXT_CODE_MAX_SIZE") != 262144 || NKNExtCodeMaxSize != 262144 {
		t.Fatalf("NKNEXT_CODE_MAX_SIZE mismatch: C=%d Go=%d", wave3RequireDefineU64(t, defs, "NKNEXT_CODE_MAX_SIZE"), NKNExtCodeMaxSize)
	}
	if uint32(wave3RequireDefineU64(t, defs, "NKNEXT_SCRATCH_SIZE")) != NKNExtScratchSize ||
		uint32(wave3RequireDefineU64(t, defs, "NKNEXT_EXT_SCRATCH_SIZE")) != NKNExtExtScratchSize ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_HDR_MAGIC")) != NKNExtHdrMagic ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_HOST_MAGIC")) != NKNExtHostMagic ||
		uint16(wave3RequireDefineU64(t, defs, "NKN_EXT_ABI_VER")) != NKNExtABIVer ||
		int(wave3RequireDefineU64(t, defs, "NKN_EXT_HDR_SIZE")) != NKNExtHdrSize ||
		int(wave3RequireDefineU64(t, defs, "NKN_EXT_HDR_CRC_LEN")) != NKNExtHdrCRCLen ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_CAM_Z8")) != NKNExtCamZ8 ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_FW_Z8_312")) != NKNExtFWZ8312 ||
		int(wave3RequireDefineU64(t, defs, "NKN_EXT_HOST_V1_BASE_SIZE")) != NKNExtHostV1BaseSize ||
		int(wave3ParseStaticAssertSizeof(t, extH, "nkn_ext_host_t", defs)) != NKNExtHostV1FullSize {
		t.Fatal("NKNEXT core ABI constants mismatch between nkn_ext_abi.h and Go")
	}

	// Registered 4CC IDs & extension kinds.
	if uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_ID_CEVABURST")) != NKNExtIDCevaBurst ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_ID_NPUP")) != NKNExtIDNPUP ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_ID_CEVAHDR")) != NKNExtIDCevaHDR {
		t.Fatal("NKN_EXT_ID_* 4CC mismatch between C headers and Go")
	}
	extKinds := wave3ParseCEnum(t, extH, "nkn_ext_kind", defs)
	if uint32(wave3RequireKeyU64(t, extKinds, "nkn_ext_kind", "NKN_EXT_KIND_PB_PROCESSOR")) != NKNExtKindPBProcessor ||
		uint32(wave3RequireKeyU64(t, extKinds, "nkn_ext_kind", "NKN_EXT_KIND_NPU_PIPELINE")) != NKNExtKindNPUPipeline ||
		uint32(wave3RequireKeyU64(t, extKinds, "nkn_ext_kind", "NKN_EXT_KIND_LV_TOOL")) != NKNExtKindLVTool ||
		uint32(wave3RequireKeyU64(t, extKinds, "nkn_ext_kind", "NKN_EXT_KIND_RAW_TOOL")) != NKNExtKindRAWTool ||
		uint32(wave3RequireKeyU64(t, extKinds, "nkn_ext_kind", "NKN_EXT_KIND_DIAG")) != NKNExtKindDiag {
		t.Fatalf("enum nkn_ext_kind C/Go mismatch: %+v", extKinds)
	}

	// Exhaustive NKN_EXT_F_* container flags (bits 0..5).
	wantExtFlags := map[string]uint32{
		"NKN_EXT_F_PLAYBACK_ONLY":   NKNExtFlagPlaybackOnly,
		"NKN_EXT_F_NEEDS_CEVA":      NKNExtFlagNeedsCEVA,
		"NKN_EXT_F_NEEDS_IPU":       NKNExtFlagNeedsIPU,
		"NKN_EXT_F_NEEDS_CAP_DRAM":  NKNExtFlagNeedsCapDRAM,
		"NKN_EXT_F_PERSISTENT_HOOK": NKNExtFlagPersistentHook,
		"NKN_EXT_F_SUPPORTS_CANCEL": NKNExtFlagSupportsCancel,
	}
	extDefs := wave3ParseCDefinesRaw(extH)
	cFlagCount := 0
	for k := range extDefs {
		if strings.HasPrefix(k, "NKN_EXT_F_") {
			cFlagCount++
			goBit, ok := wantExtFlags[k]
			if !ok {
				t.Fatalf("unmapped C flag %s in nkn_ext_abi.h", k)
			}
			if cBit := uint32(wave3RequireDefineU64(t, defs, k)); cBit != goBit {
				t.Fatalf("%s C=0x%x != Go=0x%x", k, cBit, goBit)
			}
		}
	}
	if cFlagCount != len(wantExtFlags) {
		t.Fatalf("parsed %d NKN_EXT_F_* flags, want %d", cFlagCount, len(wantExtFlags))
	}

	// Exhaustive NKN_HOST_CAP_* bits (0..13).
	wantHostCaps := []struct {
		cName string
		bit   uint
		goVal uint32
	}{
		{"NKN_HOST_CAP_CORE", 0, NKNHostCapCore},
		{"NKN_HOST_CAP_ARENA", 1, NKNHostCapArena},
		{"NKN_HOST_CAP_FS", 2, NKNHostCapFS},
		{"NKN_HOST_CAP_PLAYBACK_DB", 3, NKNHostCapPlaybackDB},
		{"NKN_HOST_CAP_RETOUCH_ZLT", 4, NKNHostCapRetouchZLT},
		{"NKN_HOST_CAP_CEVA_DSP", 5, NKNHostCapCevaDSP},
		{"NKN_HOST_CAP_IPU_NPU", 6, NKNHostCapIPUNPU},
		{"NKN_HOST_CAP_TDEC_RAW", 7, NKNHostCapTDECRaw},
		{"NKN_HOST_CAP_UI_PREVIEW", 8, NKNHostCapUIPreview},
		{"NKN_HOST_CAP_TOUCH", 9, NKNHostCapTouch},
		{"NKN_HOST_CAP_CFG_TLV", 10, NKNHostCapCfgTLV},
		{"NKN_HOST_CAP_CAP_DRAM", 11, NKNHostCapCapDRAM},
		{"NKN_HOST_CAP_NPU_CTRL", 12, NKNHostCapNPUCtrl},
		{"NKN_HOST_CAP_UI_INTERVENE", 13, NKNHostCapUIIntervene},
	}
	var v10Mask, v11Mask uint32
	seenCaps := make(map[string]bool)
	for _, tc := range wantHostCaps {
		seenCaps[tc.cName] = true
		cVal := uint32(wave3RequireDefineU64(t, defs, tc.cName))
		wantBit := uint32(1) << tc.bit
		if cVal != wantBit || tc.goVal != wantBit {
			t.Fatalf("%s mismatch: C=0x%x Go=0x%x want=0x%x", tc.cName, cVal, tc.goVal, wantBit)
		}
		if tc.bit <= 11 {
			v10Mask |= cVal
		}
		v11Mask |= cVal
	}
	for k := range extDefs {
		if strings.HasPrefix(k, "NKN_HOST_CAP_") && !seenCaps[k] {
			t.Fatalf("unmapped C host cap %s in nkn_ext_abi.h", k)
		}
	}
	if v10Mask != NKNHostCapV10Mask || v11Mask != NKNHostCapV11Mask {
		t.Fatalf("host cap mask mismatch: v10=0x%x/0x%x v11=0x%x/0x%x", v10Mask, NKNHostCapV10Mask, v11Mask, NKNHostCapV11Mask)
	}

	// Verify nkn_ext_hdr_t _Static_assert offsets against PackNKNExt / InspectNKNExt / VerifyNKNExt.
	hdrOffs := wave3ParseStaticAssertOffsets(t, extH, "nkn_ext_hdr_t", defs)
	for field, wantOff := range map[string]uint64{
		"ext_id":        0x08,
		"min_host_caps": 0x1C,
		"load_exec_va":  0x20,
		"payload_crc32": 0x30,
		"display_name":  0x38,
		"short_tag":     0x54,
		"version_str":   0x5C,
		"desc":          0x6C,
		"header_crc32":  0x7C,
	} {
		if got := wave3RequireKeyU64(t, hdrOffs, "nkn_ext_hdr_t offset", field); got != wantOff {
			t.Fatalf("nkn_ext_hdr_t.%s C offset=0x%x, want 0x%x", field, got, wantOff)
		}
	}
	payload := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 32) // 128 B AArch64 RET sled
	v11Raw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDNPUP,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NKNExtFlagNeedsIPU | NKNExtFlagPersistentHook | NKNExtFlagSupportsCancel,
		MinHostCaps:  v11Mask,
		LoadExecVA:   NKNExtExecVA,
		EntryOff:     16,
		MinScratchKB: 64,
		DisplayName:  "NPU v1.1 Parity",
		ShortTag:     "NPUP",
		VersionStr:   "1.1.0",
		Desc:         "Wave3 ABI Check",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(v1.1): %v", err)
	}
	le := binary.LittleEndian
	if le.Uint32(v11Raw[hdrOffs["ext_id"]:]) != NKNExtIDNPUP ||
		le.Uint32(v11Raw[hdrOffs["min_host_caps"]:]) != v11Mask ||
		le.Uint64(v11Raw[hdrOffs["load_exec_va"]:]) != NKNExtExecVA ||
		le.Uint32(v11Raw[hdrOffs["payload_crc32"]:]) != crc32.ChecksumIEEE(payload) ||
		decodeCStrASCII(v11Raw[hdrOffs["display_name"]:hdrOffs["display_name"]+28]) != "NPU v1.1 Parity" ||
		decodeCStrASCII(v11Raw[hdrOffs["short_tag"]:hdrOffs["short_tag"]+8]) != "NPUP" ||
		decodeCStrASCII(v11Raw[hdrOffs["version_str"]:hdrOffs["version_str"]+16]) != "1.1.0" ||
		decodeCStrASCII(v11Raw[hdrOffs["desc"]:hdrOffs["desc"]+16]) != "Wave3 ABI Check" ||
		le.Uint32(v11Raw[hdrOffs["header_crc32"]:]) != crc32.ChecksumIEEE(v11Raw[:NKNExtHdrCRCLen]) {
		t.Fatal("PackNKNExt wire offsets diverge from nkn_ext_abi.h _Static_asserts")
	}

	info, err := InspectNKNExt(v11Raw)
	if err != nil {
		t.Fatalf("InspectNKNExt(v1.1): %v", err)
	}
	if info.Header.MinHostCaps != v11Mask || info.Header.LoadExecVA != NKNExtExecVA {
		t.Fatalf("InspectNKNExt(v1.1) unexpected header: %+v", info.Header)
	}
	rep, err := VerifyNKNExt(v11Raw)
	if err != nil || !rep.Valid || !rep.RequiresV11 || len(rep.HostCaps) != 14 ||
		rep.ExecBudgetBytes != NKNExtCodeMaxSize || rep.ScratchBudgetBytes != NKNExtExtScratchSize {
		t.Fatalf("VerifyNKNExt(v1.1) mismatch: rep=%+v err=%v", rep, err)
	}

	// v1.0 container (bits 0..11) must report RequiresV11=false and 12 host caps.
	v10Raw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaHDR,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        NKNExtFlagPlaybackOnly | NKNExtFlagNeedsCEVA | NKNExtFlagNeedsCapDRAM,
		MinHostCaps:  v10Mask,
		EntryOff:     0,
		MinScratchKB: 32,
		DisplayName:  "CevaHDR v1.0",
		ShortTag:     "CHDR",
		VersionStr:   "1.0.0",
		Desc:         "HDR Merge",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(v1.0): %v", err)
	}
	rep10, err := VerifyNKNExt(v10Raw)
	if err != nil || !rep10.Valid || rep10.RequiresV11 || len(rep10.HostCaps) != 12 || rep10.KnownExtName != "CevaHDR" {
		t.Fatalf("VerifyNKNExt(v1.0) mismatch: rep=%+v err=%v", rep10, err)
	}

	// Unsupported future cap bit 14 must fail VerifyNKNExt.
	badCapRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:       NKNExtIDNPUP,
		ExtKind:     NKNExtKindNPUPipeline,
		MinHostCaps: v11Mask | (1 << 14),
		DisplayName: "Bad Cap",
		ShortTag:    "BAD",
		VersionStr:  "1.2.0",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(badCap): %v", err)
	}
	if _, ierr := InspectNKNExt(badCapRaw); ierr != nil {
		t.Fatalf("InspectNKNExt(badCap) should accept framing: %v", ierr)
	}
	if badRep, verr := VerifyNKNExt(badCapRaw); verr == nil || badRep == nil || badRep.UnknownHostCaps != (1<<14) {
		t.Fatalf("VerifyNKNExt(badCap) expected unknown cap 0x4000 rejection, got rep=%+v err=%v", badRep, verr)
	}

	// Negative checks: wrong load_exec_va, payload > NKNEXT_CODE_MAX_SIZE, unaligned entry_off, and CRC tampers.
	if _, err := PackNKNExt(&NKNExtHeader{ExtID: NKNExtIDNPUP, ExtKind: NKNExtKindNPUPipeline, LoadExecVA: 0x412A4000}, payload); err == nil {
		t.Fatal("PackNKNExt must reject non-NKNEXT_EXEC_VA load_exec_va")
	}
	if _, err := PackNKNExt(&NKNExtHeader{ExtID: NKNExtIDNPUP, ExtKind: NKNExtKindNPUPipeline}, make([]byte, NKNExtCodeMaxSize+4)); err == nil {
		t.Fatal("PackNKNExt must reject payload exceeding NKNEXT_CODE_MAX_SIZE (262144 B)")
	}
	if _, err := PackNKNExt(&NKNExtHeader{ExtID: NKNExtIDNPUP, ExtKind: NKNExtKindNPUPipeline, EntryOff: 2}, payload); err == nil {
		t.Fatal("PackNKNExt must reject unaligned entry_off")
	}
	badHdr := append([]byte(nil), v11Raw...)
	badHdr[0x10] ^= 0x04
	if _, err := VerifyNKNExt(badHdr); err == nil {
		t.Fatal("VerifyNKNExt must reject header CRC tamper")
	}
	badPay := append([]byte(nil), v11Raw...)
	badPay[NKNExtHdrSize] ^= 0x80
	if _, err := VerifyNKNExt(badPay); err == nil {
		t.Fatal("VerifyNKNExt must reject payload CRC tamper")
	}
}

// ============================================================================
// 3B. Wave-3B Unified 8-Mode CEVABRST.NKX, NPUCSTM.NKX & Full ABI Struct Parity
// ============================================================================

func TestWave3BUnifiedCevaBurstAndNPUPCParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	extH := wave3ReadFirmwareFile(t, "nkn_ext_abi.h")
	cbrsC := wave3ReadFirmwareFile(t, "ext_cevaburst.c")
	tripH := wave3ReadFirmwareFile(t, "ext_cevaburst_tripod.h")
	hdrH := wave3ReadFirmwareFile(t, "ext_cevahdr.h")
	npupH := wave3ReadFirmwareFile(t, "ext_npu_custom.h")
	npupC := wave3ReadFirmwareFile(t, "ext_npu_custom.c")
	pbH := wave3ReadFirmwareFile(t, "mod_playback_menu.h")
	ldrH := wave3ReadFirmwareFile(t, "mod_ext_loader.h")
	brgH := wave3ReadFirmwareFile(t, "mod_ext_host_bridge.h")
	defs := wave3MergeDefs(modH, extH, tripH, hdrH, npupH, pbH, ldrH, brgH, cbrsC)

	// 3B.1: Exhaustive C-to-Go sizeof parity for ALL 21 ABI structs in nkn_ext_abi.h,
	// ext_cevahdr.h, ext_cevaburst_tripod.h, mod_playback_menu.h, mod_ext_loader.h & mod_ext_host_bridge.h.
	structSizes := []struct {
		src      string
		typeName string
		goSize   uint64
	}{
		{extH, "nkn_ext_hdr_t", NKNExtHdrSize},
		{extH, "nkn_ext_host_t", NKNExtHostV1FullSize},
		{extH, "nkn_ext_subj_box_t", NKNExtSubjBoxSize},
		{extH, "nkn_ext_photo_info_t", NKNExtPhotoInfoSize},
		{extH, "nkn_ext_save_req_t", NKNExtSaveReqSize},
		{extH, "nkn_ext_probe_info_t", NKNExtProbeInfoSize},
		{extH, "nkn_ext_init_arg_t", NKNExtInitArgSize},
		{extH, "nkn_ext_tick_arg_t", NKNExtTickArgSize},
		{extH, "nkn_ext_unload_arg_t", NKNExtUnloadArgSize},
		{extH, "nkn_ext_kran_in_t", NKNExtKRANInSize},
		{extH, "nkn_ext_kran_out_t", NKNExtKRANOutSize},
		{extH, "nkn_ext_npu_req_t", NKNExtNPUReqSize},
		{extH, "nkn_ext_npu_res_t", NKNExtNPUResSize},
		{extH, "nkn_ext_lv_frame_t", NKNExtLVFrameSize},
		{extH, "nkn_ext_npu_job_t", NKNExtNPUJobSize},
		{extH, "nkn_ext_draw_cmd_t", NKNExtDrawCmdSize},
		{extH, "nkn_ext_param_desc_t", NKNExtParamDescSize},
		{extH, "nkn_ext_param_val_t", NKNExtParamValSize},
		{extH, "nkn_ext_ui_render_arg_t", NKNExtUIRenderArgSize},
		{extH, "nkn_ext_cevaburst_req_t", NKNExtCevaBurstReqSize},
		{extH, "nkn_ext_cevaburst_res_t", NKNExtCevaBurstResSize},
		{hdrH, "nkn_ext_cevahdr_req_t", NKNExtCevaHDRReqSize},
		{hdrH, "nkn_ext_cevahdr_res_t", NKNExtCevaHDRResSize},
		{tripH, "cbrs_tripod_ctx_t", CBRSTripodCtxSize},
		{pbH, "mod_pb_cevaburst_req_t", ModPBCevaBurstReqSize},
		{ldrH, "mod_ext_entry_t", 128},
		{brgH, "mod_ext_bridge_slot_t", 64},
		{brgH, "z8_subj_part_box_t", 0x24},
		{brgH, "z8_subj_entry_t", 0xE8},
		{brgH, "z8_subj_ring_slot_t", 0x1D28},
		{brgH, "z8_tdec_param_t", 0x90},
		{brgH, "z8_disp1_geom_t", 0x28},
		{brgH, "z8_retouch_bayer_desc_t", 0x50},
	}
	for _, ss := range structSizes {
		if got := wave3ParseStaticAssertSizeof(t, ss.src, ss.typeName, defs); got != ss.goSize {
			t.Fatalf("sizeof(%s) C=%d != Go=%d", ss.typeName, got, ss.goSize)
		}
	}

	// Verify frozen v1/v1.1 nkn_ext_host_t function-pointer offsets (+0x08..+0x168).
	hostOffs := wave3ParseStaticAssertOffsets(t, extH, "nkn_ext_host_t", defs)
	for field, wantOff := range map[string]uint64{
		"host_caps":            0x08,
		"shutdown_requested":   0x10,
		"alloc_arena":          0x60,
		"fs_open":              0x70,
		"ceva_dsp_submit":      0xC0,
		"ui_progress":          0xE0,
		"cfg_tlv_set":          0x108,
		"npu_lv_frame_acquire": 0x110,
		"npu_set_class_thresh": 0x138,
		"ui_overlay_draw":      0x140,
		"ui_set_interlock":     0x168,
	} {
		if got := wave3RequireKeyU64(t, hostOffs, "nkn_ext_host_t offset", field); got != wantOff {
			t.Fatalf("nkn_ext_host_t.%s C offset=0x%x, want 0x%x", field, got, wantOff)
		}
	}

	// Verify KRAN, CevaHDR, Tripod ctx, Playback manifest, and Loader offsets.
	kranOffs := wave3ParseStaticAssertOffsets(t, extH, "nkn_ext_kran_out_t", defs)
	if kranOffs["dx_q4"] != 0x14 || kranOffs["dy_q4"] != 0x18 || kranOffs["inliers"] != 0x1C {
		t.Fatalf("nkn_ext_kran_out_t offsets mismatch: %+v", kranOffs)
	}
	hdrReqOffs := wave3ParseStaticAssertOffsets(t, hdrH, "nkn_ext_cevahdr_req_t", defs)
	if hdrReqOffs["ev_step_6th"] != 0x10 || hdrReqOffs["black_level"] != 0x20 || hdrReqOffs["res"] != 0x30 {
		t.Fatalf("nkn_ext_cevahdr_req_t offsets mismatch: %+v", hdrReqOffs)
	}
	hdrResOffs := wave3ParseStaticAssertOffsets(t, hdrH, "nkn_ext_cevahdr_res_t", defs)
	if hdrResOffs["detected_ev_span_6th"] != 0x10 || hdrResOffs["estimated_ev_6th"] != 0x14 ||
		hdrResOffs["clipped_pixels_recovered"] != 0x24 || hdrResOffs["merged_buf_va"] != 0x50 {
		t.Fatalf("nkn_ext_cevahdr_res_t offsets mismatch: %+v", hdrResOffs)
	}
	tripOffs := wave3ParseStaticAssertOffsets(t, tripH, "cbrs_tripod_ctx_t", defs)
	if tripOffs["acc_sum"] != CBRSTripodCtxAccSumOff {
		t.Fatalf("cbrs_tripod_ctx_t.acc_sum C offset=0x%x != Go=0x%x", tripOffs["acc_sum"], CBRSTripodCtxAccSumOff)
	}
	pbReqOffs := wave3ParseStaticAssertOffsets(t, pbH, "mod_pb_cevaburst_req_t", defs)
	if pbReqOffs["crc32"] != ModPBCevaBurstCRCOff {
		t.Fatalf("mod_pb_cevaburst_req_t.crc32 C offset=%d != Go=%d", pbReqOffs["crc32"], ModPBCevaBurstCRCOff)
	}
	ldrOffs := wave3ParseStaticAssertOffsets(t, ldrH, "mod_ext_loader_state_t", defs)
	if ldrOffs["fn_fs_enum_dir"] != 0x68 || ldrOffs["host"] != 0x80 ||
		ldrOffs["entries"] != 0x1F0 || ldrOffs["active_interlock_mask"] != 0x9F0 {
		t.Fatalf("mod_ext_loader_state_t offsets mismatch: %+v", ldrOffs)
	}

	// 3B.2: Verify NKNEXT v1.1 ops (1..7), errs (0..26 incl. SLOT_LOCKED/CONFLICT), draw ops, interlocks & NPU slots.
	opEnum := wave3ParseCEnum(t, extH, "nkn_ext_op", defs)
	for cName, goVal := range map[string]uint32{
		"NKN_EXT_OP_PROBE":     NKNExtOpProbe,
		"NKN_EXT_OP_INIT":      NKNExtOpInit,
		"NKN_EXT_OP_RUN":       NKNExtOpRun,
		"NKN_EXT_OP_TICK":      NKNExtOpTick,
		"NKN_EXT_OP_UNLOAD":    NKNExtOpUnload,
		"NKN_EXT_OP_SET_PARAM": NKNExtOpSetParam,
		"NKN_EXT_OP_UI_RENDER": NKNExtOpUIRender,
	} {
		if got := uint32(wave3RequireKeyU64(t, opEnum, "nkn_ext_op", cName)); got != goVal {
			t.Fatalf("%s C=%d != Go=%d", cName, got, goVal)
		}
	}
	errEnum := wave3ParseCEnum(t, extH, "nkn_ext_err", defs)
	if uint32(wave3RequireKeyU64(t, errEnum, "nkn_ext_err", "NKN_EXT_OK")) != NKNExtErrOK ||
		uint32(wave3RequireKeyU64(t, errEnum, "nkn_ext_err", "NKN_EXT_ERR_SLOT_LOCKED")) != NKNExtErrSlotLocked ||
		uint32(wave3RequireKeyU64(t, errEnum, "nkn_ext_err", "NKN_EXT_ERR_CONFLICT")) != NKNExtErrConflict {
		t.Fatalf("enum nkn_ext_err C/Go mismatch: %+v", errEnum)
	}
	drawEnum := wave3ParseCEnum(t, extH, "nkn_ext_draw_op", defs)
	if uint32(wave3RequireKeyU64(t, drawEnum, "nkn_ext_draw_op", "NKN_EXT_DRAW_NONE")) != NKNExtDrawNone ||
		uint32(wave3RequireKeyU64(t, drawEnum, "nkn_ext_draw_op", "NKN_EXT_DRAW_BOX_LABEL")) != NKNExtDrawBoxLabel {
		t.Fatalf("enum nkn_ext_draw_op C/Go mismatch: %+v", drawEnum)
	}
	if uint32(wave3RequireDefineU64(t, defs, "NKN_IPU_SLOT_SCENE7_LOCKED")) != NKNExtIPUSlotScene7Locked ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_IPU_SLOT_SANDBOX")) != NKNExtIPUSlotSandbox ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_IPU_MSG_SCENE7_LOCKED")) != NKNExtIPUMsgScene7Locked ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_IPU_MSG_SLOT8")) != NKNExtIPUMsgSlot8 ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_SUBJ_OSD_ONLY")) != NKNExtSubjOSDOnly ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_SUBJ_APPEND")) != NKNExtSubjAppend ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_SUBJ_REPLACE")) != NKNExtSubjReplace ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_ILOCK_VALID_MASK")) != NKNExtIlockValidMask ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_PARAM_CHOICE")) != NKNExtParamChoice ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_PARAM_SLIDER")) != NKNExtParamSlider ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_MAX_PARAMS")) != NKNExtMaxParams ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_EXT_HUD_PILL_CAP")) != NKNExtHUDPillCap {
		t.Fatal("NKNEXT v1.1 NPU/interlock/param constants mismatch vs nkn_ext_abi.h")
	}

	// 3B.3: Unified 10-mode CEVABRST.NKX ("CBRS" v2.0.0) C-to-Go parity (ext_cevaburst.c & ext_cevaburst_tripod.h).
	baseCBRSModes := wave3ParseCEnum(t, extH, "nkn_cevaburst_mode", defs)
	for k, v := range baseCBRSModes {
		defs[k] = strconv.FormatUint(v, 10)
	}
	uniModes := wave3ParseCEnum(t, cbrsC, "cbrs_unified_mode", defs)
	if uint32(wave3RequireKeyU64(t, uniModes, "cbrs_unified_mode", "CBRS_MODE_OPTICS_SINGLE")) != CBRSModeOpticsSingle ||
		CBRSModeName(CBRSModeOpticsSingle) != "Optics 1x" {
		t.Fatalf("CBRS_MODE_OPTICS_SINGLE C/Go mismatch: %+v", uniModes)
	}
	wantUniModes := []struct {
		cName string
		goVal uint32
		label string
	}{
		{"CBRS_MODE_STACK_1X", CBRSModeStack1x, "1x"},
		{"CBRS_MODE_SUPERRES_2X", CBRSModeSuperRes2x, "2x"},
		{"CBRS_MODE_HDR_FUSION", CBRSModeHDRFusion, "HDR"},
		{"CBRS_MODE_LIVE_ND", CBRSModeLiveND, "Live ND"},
		{"CBRS_MODE_LIVE_COMP", CBRSModeLiveComp, "Live Composite"},
		{"CBRS_MODE_LIGHTEN", CBRSModeLighten, "Lighten"},
		{"CBRS_MODE_DARKEN", CBRSModeDarken, "Darken"},
		{"CBRS_MODE_CROWD_TRIM", CBRSModeCrowdTrim, "Crowd Trim"},
		{"CBRS_MODE_FOCUS_STACK", CBRSModeFocusStack, "Focus Stack"},
		{"CBRS_MODE_OPTICS_1X", CBRSModeOptics1x, "Optics 1x"},
	}
	var builtMask uint32
	for _, um := range wantUniModes {
		cVal := uint32(wave3RequireKeyU64(t, uniModes, "cbrs_unified_mode", um.cName))
		if cVal != um.goVal {
			t.Fatalf("%s C=%d != Go=%d", um.cName, cVal, um.goVal)
		}
		if CBRSModeName(cVal) != um.label {
			t.Fatalf("CBRSModeName(%d)=%q, want %q", cVal, CBRSModeName(cVal), um.label)
		}
		builtMask |= 1 << cVal
	}
	if uint32(wave3RequireKeyU64(t, uniModes, "cbrs_unified_mode", "CBRS_MODE_MAX")) != CBRSModeMax {
		t.Fatalf("CBRS_MODE_MAX C=%d != Go=%d", uniModes["CBRS_MODE_MAX"], CBRSModeMax)
	}
	cModeMask := uint32(wave3RequireDefineU64(t, defs, "CBRS_UNIFIED_MODE_MASK"))
	if CBRSUnifiedModeMask != 0x000007FE || cModeMask != CBRSUnifiedModeMask || builtMask != cModeMask {
		t.Fatalf("CBRS_UNIFIED_MODE_MASK mismatch: C=0x%08x Go=0x%08x built=0x%08x", cModeMask, CBRSUnifiedModeMask, builtMask)
	}
	if uint32(wave3RequireDefineU64(t, defs, "CBRS_MIN_HOST_CAPS")) != CBRSMinHostCaps ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_PARAM_MODE")) != CBRSParamMode ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_PARAM_LC_THRESH")) != CBRSParamLCThresh ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_PARAM_WARMUP_K")) != CBRSParamWarmupK ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_PARAM_OPT_PRESET")) != CBRSParamOptPreset ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_PARAM_COUNT")) != CBRSParamCount ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_LC_THRESH_MIN")) != CBRSLCThreshMin ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_LC_THRESH_MAX")) != CBRSLCThreshMax ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_LC_THRESH_STEP")) != CBRSLCThreshStep ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_LC_THRESH_DEF")) != CBRSLCThreshDef ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_PRESET_MASK")) != CBRSOptWPresetMask ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_HDF_SHIFT")) != CBRSOptWHDFShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_LOCA_SHIFT")) != CBRSOptWLoCAShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_BLOOM_SHIFT")) != CBRSOptWBloomShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_KNEE_SHIFT")) != CBRSOptWKneeShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_LACA_SHIFT")) != CBRSOptWLaCAShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_CHAIN_SHIFT")) != CBRSOptWChainShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_GRAIN_SHIFT")) != CBRSOptWGrainShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_GRAIN_MASK")) != CBRSOptWGrainMask ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_HI_CA_BEFORE")) != CBRSOptWHiCABefore ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_OPTW_HI_LACA_FLIP")) != CBRSOptWHiLacaFlip ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_RES_F_IMU_USED")) != CBRSResFIMUUsed ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_RES_F_IMU_SEEDS")) != CBRSResFIMUSeeds ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_RES_F_OPTICS_APPLIED")) != CBRSResFOpticsApplied ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_RES_OPT_STAGES_SHIFT")) != CBRSResOptStagesShift ||
		uint32(wave3RequireDefineU64(t, defs, "CBRS_TRIPOD_CTX_MAGIC")) != CBRSTripodCtxMagic ||
		uint32(wave3RequireDefineU64(t, defs, "MOD_PB_CEVABURST_MAGIC")) != ModPBCevaBurstMagic {
		t.Fatal("CBRS unified v2.0.0 / optics / tripod / playback manifest constants mismatch vs C headers")
	}
	tripModes := wave3ParseCEnum(t, tripH, "cbrs_tripod_mode", defs)
	if uint32(wave3RequireKeyU64(t, tripModes, "cbrs_tripod_mode", "CBRS_TRIPOD_LIVE_ND")) != CBRSTripodLiveND ||
		uint32(wave3RequireKeyU64(t, tripModes, "cbrs_tripod_mode", "CBRS_TRIPOD_LIVE_COMP")) != CBRSTripodLiveComp ||
		uint32(wave3RequireKeyU64(t, tripModes, "cbrs_tripod_mode", "CBRS_TRIPOD_LIGHTEN")) != CBRSTripodLighten ||
		uint32(wave3RequireKeyU64(t, tripModes, "cbrs_tripod_mode", "CBRS_TRIPOD_DARKEN")) != CBRSTripodDarken ||
		uint32(wave3RequireKeyU64(t, tripModes, "cbrs_tripod_mode", "CBRS_TRIPOD_CROWD_TRIM")) != CBRSTripodCrowdTrim {
		t.Fatalf("enum cbrs_tripod_mode C/Go mismatch: %+v", tripModes)
	}
	for _, tok := range []string{
		"NKN_EXT_F_PERSISTENT_HOOK",
		"CBRS_UNIFIED_MODE_MASK",
		`"CevaBurst Unified"`,
		`"2.0.0"`,
		`"IMU+FS+Opt"`,
	} {
		if !strings.Contains(cbrsC, tok) {
			t.Fatalf("ext_cevaburst.c missing unified v2.0.0 probe token %s", tok)
		}
	}

	// 3B.4: NPUCSTM.NKX ("NPUP" v1.1) C-to-Go parity (ext_npu_custom.h & ext_npu_custom.c).
	if uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_EXT_ID")) != NKNExtIDNPUP ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_EXT_FLAGS")) != NPUPExtFlags ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_MIN_HOST_CAPS")) != NPUPMinHostCaps ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_PARAM_INJECT_MODE")) != NPUPParamInjectMode ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_PARAM_CONF_THRESH")) != NPUPParamConfThresh ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_CONF_MIN_PCT")) != NPUPConfMinPct ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_CONF_MAX_PCT")) != NPUPConfMaxPct ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_CONF_STEP_PCT")) != NPUPConfStepPct ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_CONF_DEFAULT_PCT")) != NPUPConfDefaultPct ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_OUT_TENSOR_CAP")) != NPUPOutTensorCap ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_NPUP_STAGE_BUF_CAP")) != NPUPStageBufCap {
		t.Fatal("NPUCSTM.NKX constants mismatch between ext_npu_custom.h and af_model.go")
	}
	if !strings.Contains(npupC, "NKN_IPU_SLOT_SANDBOX") || strings.Contains(npupC, "NKN_IPU_SLOT_SCENE7_LOCKED") {
		t.Fatal("ext_npu_custom.c Slot-8 sandbox / zero-Slot-5 invariant violated")
	}

	// 3B.5: End-to-end PackNKNExt + VerifyNKNExt + NKNExtProbeInfo round-trips for
	// unified CEVABRST.NKX (v2.0.0 10-mode 0x7FE & v1.1.0 8-mode 0x1FE) and NPUCSTM.NKX (NPUP v1.1).
	payload := bytes.Repeat([]byte{0xC0, 0x03, 0x5F, 0xD6}, 32)
	uniV2Raw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        CBRSUnifiedExtFlags,
		MinHostCaps:  CBRSMinHostCaps,
		LoadExecVA:   NKNExtExecVA,
		EntryOff:     0,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst Unified",
		ShortTag:     "CBRS",
		VersionStr:   "2.0.0",
		Desc:         "IMU/FS/Optics",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(unified CBRS v2.0.0): %v", err)
	}
	uniV2Rep, err := VerifyNKNExt(uniV2Raw)
	if err != nil || !uniV2Rep.Valid || !uniV2Rep.PersistentHook || !uniV2Rep.OptionalV11UI ||
		uniV2Rep.ExpectedModeCount != 10 || uniV2Rep.ExpectedModeMask != 0x7FE ||
		strings.Join(uniV2Rep.SupportedModes, " / ") != "1x / 2x / HDR / Live ND / Live Composite / Lighten / Darken / Crowd Trim / Focus Stack / Optics 1x" {
		t.Fatalf("VerifyNKNExt(unified CBRS v2.0.0) mismatch: rep=%+v err=%v", uniV2Rep, err)
	}
	uniRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDCevaBurst,
		ExtKind:      NKNExtKindPBProcessor,
		Flags:        CBRSUnifiedExtFlags,
		MinHostCaps:  CBRSMinHostCaps,
		LoadExecVA:   NKNExtExecVA,
		EntryOff:     0,
		MinScratchKB: 64,
		DisplayName:  "CevaBurst Unified",
		ShortTag:     "CBRS",
		VersionStr:   "1.1.0",
		Desc:         "1x/2x/HDR/Live",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(unified CBRS v1.1.0): %v", err)
	}
	uniRep, err := VerifyNKNExt(uniRaw)
	if err != nil || !uniRep.Valid || !uniRep.PersistentHook || !uniRep.OptionalV11UI ||
		uniRep.ExpectedModeCount != 8 || uniRep.ExpectedModeMask != 0x1FE ||
		strings.Join(uniRep.SupportedModes, " / ") != "1x / 2x / HDR / Live ND / Live Composite / Lighten / Darken / Crowd Trim" {
		t.Fatalf("VerifyNKNExt(unified CBRS v1.1.0) mismatch: rep=%+v err=%v", uniRep, err)
	}

	npupRaw, err := PackNKNExt(&NKNExtHeader{
		ExtID:        NKNExtIDNPUP,
		ExtKind:      NKNExtKindNPUPipeline,
		Flags:        NPUPExtFlags,
		MinHostCaps:  NPUPMinHostCaps,
		LoadExecVA:   NKNExtExecVA,
		EntryOff:     0,
		MinScratchKB: 124,
		DisplayName:  "Custom NPU Pipeline",
		ShortTag:     "NPUP",
		VersionStr:   "1.0.0",
		Desc:         "S8+AF+UI",
	}, payload)
	if err != nil {
		t.Fatalf("PackNKNExt(NPUP): %v", err)
	}
	npupRep, err := VerifyNKNExt(npupRaw)
	if err != nil || !npupRep.Valid || !npupRep.RequiresV11 || !npupRep.PersistentHook ||
		npupRep.ExpectedModeCount != 3 || npupRep.ExpectedModeMask != 0x07 ||
		!strings.Contains(npupRep.SlotPolicy, "Slot 5") {
		t.Fatalf("VerifyNKNExt(NPUP) mismatch: rep=%+v err=%v", npupRep, err)
	}
}

// ============================================================================
// 4. AF Model Slot Table (9 IPU + 3 NP2K, Slot-5 Hard Lockout) & ZMD1 Parity
// ============================================================================

func TestWave3AFModelSlotTableCParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	afH := wave3ReadFirmwareFile(t, "mod_af_model.h")
	afC := wave3ReadFirmwareFile(t, "mod_af_model.c")
	defs := wave3MergeDefs(modH, afH, afC)

	// Verify counts & Slot-5 hard lockout constants.
	ipuCnt := int(wave3RequireDefineU64(t, defs, "NKN_MDL_IPU_SLOT_COUNT"))
	np2kCnt := int(wave3RequireDefineU64(t, defs, "NKN_MDL_NP2K_SLOT_COUNT"))
	if ipuCnt != 9 || np2kCnt != 3 {
		t.Fatalf("slot counts C IPU=%d NP2K=%d, want 9 and 3", ipuCnt, np2kCnt)
	}
	if len(ListAFModelSlots()) != ipuCnt+np2kCnt {
		t.Fatalf("Go ListAFModelSlots() len=%d, want %d", len(ListAFModelSlots()), ipuCnt+np2kCnt)
	}
	if uint8(wave3RequireDefineU64(t, defs, "NKN_MDL_IPU_BLOCKED_SLOT")) != AFModelIPUBlockedSlot ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_MDL_IPU_BLOCKED_MSG_ID")) != AFModelIPUBlockedMsgID {
		t.Fatal("Slot-5 hard lockout constants mismatch between mod_af_model.h and af_model.go")
	}

	// Parse C g_z8_ipu_slots blocked flags from mod_af_model.c.
	cleanC := wave3StripCComments(afC)
	reIPUTbl := regexp.MustCompile(`g_z8_ipu_slots\[[^\]]+\]\s*=\s*\{([\s\S]*?)\n\};`)
	ipuTblMatch := reIPUTbl.FindStringSubmatch(cleanC)
	if ipuTblMatch == nil {
		t.Fatal("missing g_z8_ipu_slots table in mod_af_model.c")
	}
	reSlotRow := regexp.MustCompile(`\{([^{}]+)\}`)
	cIPURows := reSlotRow.FindAllStringSubmatch(ipuTblMatch[1], -1)
	if len(cIPURows) != ipuCnt {
		t.Fatalf("parsed %d rows in g_z8_ipu_slots, want %d", len(cIPURows), ipuCnt)
	}

	// Parse C CompatHash32 arrays from mod_af_model.c.
	cIPUCompat := wave3ParseCUintArray(t, afC, "g_z8_ipu_compat", defs)
	cNP2KCompat := wave3ParseCUintArray(t, afC, "g_z8_np2k_compat", defs)
	if len(cIPUCompat) != ipuCnt || len(cNP2KCompat) != np2kCnt {
		t.Fatalf("compat hash array lengths mismatch: ipu=%d np2k=%d", len(cIPUCompat), len(cNP2KCompat))
	}

	// Verify all 9 IPU slots (0..8) bit-for-bit against Go LookupIPUSlot.
	var prevEnd uint64
	for i := 0; i < ipuCnt; i++ {
		prefix := fmt.Sprintf("Z8_IPU_S%d_", i)
		cMsgID := uint32(wave3RequireDefineU64(t, defs, prefix+"MSG_ID"))
		cS4RO := uint32(wave3RequireDefineU64(t, defs, prefix+"S4RO_VA"))
		cSubpPA := wave3RequireDefineU64(t, defs, prefix+"SUBP_PA")
		cCap := uint32(wave3RequireDefineU64(t, defs, prefix+"CAP"))
		cCmdOff := uint32(wave3RequireDefineU64(t, defs, prefix+"CMD_OFF"))
		cCmdSz := uint32(wave3RequireDefineU64(t, defs, prefix+"CMD_SZ"))
		cBlobSz := uint32(wave3RequireDefineU64(t, defs, prefix+"BLOB_SZ"))
		cWorkSz := uint32(wave3RequireDefineU64(t, defs, prefix+"WORK_SZ"))

		// 12th element in nkn_zmd_slot_meta_t initializer is `blocked`.
		fields := strings.Split(cIPURows[i][1], ",")
		var nonEmpty []string
		for _, f := range fields {
			if s := strings.TrimSpace(f); s != "" {
				nonEmpty = append(nonEmpty, s)
			}
		}
		if len(nonEmpty) != 12 {
			t.Fatalf("g_z8_ipu_slots[%d] field count=%d, want 12", i, len(nonEmpty))
		}
		cBlockedVal, err := wave3EvalCExpr(nonEmpty[11], defs, 0)
		if err != nil {
			t.Fatalf("g_z8_ipu_slots[%d].blocked parse: %v", i, err)
		}
		cBlocked := cBlockedVal != 0

		goSlot, ok := LookupIPUSlot(uint8(i))
		if !ok {
			t.Fatalf("Go LookupIPUSlot(%d) missing", i)
		}
		if goSlot.RPCOrMsgID != cMsgID || goSlot.S4ROVA != cS4RO || goSlot.SUBPPA != cSubpPA ||
			goSlot.MaxSlotCap != cCap || goSlot.CmdOff != cCmdOff || goSlot.StockCmdSize != cCmdSz ||
			goSlot.StockBlobSize != cBlobSz || goSlot.WorkBufReq != cWorkSz || goSlot.Blocked != cBlocked {
			t.Fatalf("IPU Slot %d C/Go mismatch:\n  C : msg=0x%04x s4ro=0x%08x subp=0x%010x cap=0x%x cmd_off=0x%x cmd_sz=0x%x blob=0x%x work=0x%x blocked=%v\n  Go: msg=0x%04x s4ro=0x%08x subp=0x%010x cap=0x%x cmd_off=0x%x cmd_sz=0x%x blob=0x%x work=0x%x blocked=%v",
				i, cMsgID, cS4RO, cSubpPA, cCap, cCmdOff, cCmdSz, cBlobSz, cWorkSz, cBlocked,
				goSlot.RPCOrMsgID, goSlot.S4ROVA, goSlot.SUBPPA, goSlot.MaxSlotCap, goSlot.CmdOff, goSlot.StockCmdSize, goSlot.StockBlobSize, goSlot.WorkBufReq, goSlot.Blocked)
		}
		if goSlot.CompatHash32() != uint32(cIPUCompat[i]) {
			t.Fatalf("IPU Slot %d CompatHash32 C=0x%08x != Go=0x%08x", i, cIPUCompat[i], goSlot.CompatHash32())
		}
		if i > 0 && cSubpPA != prevEnd {
			t.Fatalf("IPU Slot %d SUBP boundary non-contiguous: 0x%x != prev_end 0x%x", i, cSubpPA, prevEnd)
		}
		prevEnd = cSubpPA + uint64(cCap)

		// Slot 5 (760 / 0x02F8 / 0x0A010EC000) MUST be blocked in BOTH C and Go; all other slots unblocked.
		if i == 5 {
			if !cBlocked || !goSlot.Blocked || goSlot.Alias != "760" ||
				goSlot.RPCOrMsgID != 0x02F8 || goSlot.SUBPPA != 0x0A010EC000 {
				t.Fatalf("Slot 5 hard-lockout invariant violated: cBlocked=%v goSlot=%+v", cBlocked, goSlot)
			}
		} else if cBlocked || goSlot.Blocked {
			t.Fatalf("IPU Slot %d unexpectedly marked blocked (c=%v go=%v)", i, cBlocked, goSlot.Blocked)
		}
	}
	ipuPoolBase := wave3RequireDefineU64(t, defs, "Z8_312_IPU_POOL_BASE_PA")
	ipuPoolTotal := wave3RequireDefineU64(t, defs, "Z8_312_IPU_POOL_TOTAL_SZ")
	if prevEnd-ipuPoolBase != ipuPoolTotal {
		t.Fatalf("IPU 9-slot total span=0x%x != Z8_312_IPU_POOL_TOTAL_SZ=0x%x", prevEnd-ipuPoolBase, ipuPoolTotal)
	}
	if err := CheckSlot5Lockout(ZMDCoprocIPUPCNNPCmd, 5, 0x02BC); err == nil {
		t.Fatal("CheckSlot5Lockout must reject slot=5")
	}
	if err := CheckSlot5Lockout(ZMDCoprocIPUPCNNPCmd, 0, 0x02F8); err == nil {
		t.Fatal("CheckSlot5Lockout must reject msg_id=0x02F8")
	}
	if _, _, err := PackZMD([]byte{0x80, 0x40, 0x00, 0x00}, ZMDPackOptions{SlotToken: "760"}); err == nil {
		t.Fatal("PackZMD must refuse Slot 5 (760)")
	}

	// Verify all 3 NP2K slots (M0..M2) bit-for-bit against Go LookupNP2KSlot.
	cNeuProWorkBuf := uint32(wave3RequireDefineU64(t, defs, "NKN_NEUPRO_WORKBUF_SZ"))
	if cNeuProWorkBuf != XM6NeuProWorkBufReq {
		t.Fatalf("NKN_NEUPRO_WORKBUF_SZ C=0x%x != Go=0x%x", cNeuProWorkBuf, XM6NeuProWorkBufReq)
	}
	for i := 0; i < np2kCnt; i++ {
		prefix := fmt.Sprintf("Z8_NP2K_M%d_", i)
		cFuncID := uint32(wave3RequireDefineU64(t, defs, prefix+"FUNC_ID"))
		cS4RO := uint32(wave3RequireDefineU64(t, defs, prefix+"S4RO_VA"))
		cSubpPA := wave3RequireDefineU64(t, defs, prefix+"SUBP_PA")
		cStockSz := uint32(wave3RequireDefineU64(t, defs, prefix+"STOCK_SZ"))
		cCap := uint32(wave3RequireDefineU64(t, defs, prefix+"CAP"))

		goSlot, ok := LookupNP2KSlot(uint8(i))
		if !ok {
			t.Fatalf("Go LookupNP2KSlot(%d) missing", i)
		}
		if goSlot.RPCOrMsgID != cFuncID || goSlot.S4ROVA != cS4RO || goSlot.SUBPPA != cSubpPA ||
			goSlot.StockBlobSize != cStockSz || goSlot.MaxSlotCap != cCap ||
			goSlot.WorkBufReq != cNeuProWorkBuf || goSlot.Blocked {
			t.Fatalf("NP2K M%d C/Go mismatch:\n  C : func=0x%04x s4ro=0x%08x subp=0x%010x stock=0x%x cap=0x%x work=0x%x\n  Go: func=0x%04x s4ro=0x%08x subp=0x%010x stock=0x%x cap=0x%x work=0x%x blocked=%v",
				i, cFuncID, cS4RO, cSubpPA, cStockSz, cCap, cNeuProWorkBuf,
				goSlot.RPCOrMsgID, goSlot.S4ROVA, goSlot.SUBPPA, goSlot.StockBlobSize, goSlot.MaxSlotCap, goSlot.WorkBufReq, goSlot.Blocked)
		}
		if goSlot.CompatHash32() != uint32(cNP2KCompat[i]) {
			t.Fatalf("NP2K M%d CompatHash32 C=0x%08x != Go=0x%08x", i, cNP2KCompat[i], goSlot.CompatHash32())
		}
		if i > 0 && cSubpPA != prevEnd {
			t.Fatalf("NP2K M%d SUBP boundary non-contiguous: 0x%x != prev_end 0x%x", i, cSubpPA, prevEnd)
		}
		prevEnd = cSubpPA + uint64(cCap)
	}
	if np2kTail := wave3RequireDefineU64(t, defs, "Z8_312_NP2K_TAIL_PA"); prevEnd != np2kTail {
		t.Fatalf("NP2K M2 end=0x%x != Z8_312_NP2K_TAIL_PA=0x%x", prevEnd, np2kTail)
	}

	// Verify ZMD1 256-byte header constants and every _Static_assert field offset in mod_af_model.h.
	if uint32(wave3RequireDefineU64(t, defs, "NKN_ZMD_MAGIC")) != ZMDMagic ||
		uint16(wave3RequireDefineU64(t, defs, "NKN_ZMD_VERSION")) != ZMDVersion ||
		int(wave3RequireDefineU64(t, defs, "NKN_ZMD_HDR_SIZE")) != ZMDHeaderSize ||
		ZMDHeaderSize != 256 ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_ZMD_CAM_Z8")) != ZMDCamZ8 ||
		uint32(wave3RequireDefineU64(t, defs, "NKN_ZMD_FW_Z8_312")) != ZMDFwZ8312 ||
		wave3ParseStaticAssertSizeof(t, afH, "nkn_zmd_tensor_t", defs) != 12 ||
		wave3ParseStaticAssertSizeof(t, afH, "nkn_zmd_hdr_t", defs) != 256 {
		t.Fatal("ZMD1 header constants/sizes mismatch vs mod_af_model.h")
	}

	zmdOffs := wave3ParseStaticAssertOffsets(t, afH, "nkn_zmd_hdr_t", defs)
	for field, wantOff := range map[string]uint64{
		"coproc_kind":     0x10,
		"target_slot":     0x12,
		"rpc_or_msg_id":   0x14,
		"payload_offset":  0x20,
		"payload_crc32":   0x34,
		"num_inputs":      0x40,
		"in_t":            0x54,
		"out_t":           0x60,
		"display_name":    0x90,
		"np2k_eff_th":     0xD8,
		"rollback_policy": 0xEC,
		"header_crc32":    0xFC,
	} {
		if got := wave3RequireKeyU64(t, zmdOffs, "nkn_zmd_hdr_t offset", field); got != wantOff {
			t.Fatalf("nkn_zmd_hdr_t.%s C offset=0x%x, want 0x%x", field, got, wantOff)
		}
	}
	birdSlot, _ := LookupIPUSlot(6)
	zmdPay := []byte{0x80, 0x40, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00}
	payCRC := crc32.ChecksumIEEE(zmdPay)
	hdr := ZMDHeader{
		Magic:           ZMDMagic,
		FormatVer:       ZMDVersion,
		HdrSize:         ZMDHeaderSize,
		TargetCamID:     ZMDCamZ8,
		TargetFWVer:     ZMDFwZ8312,
		CoprocKind:      ZMDCoprocIPUPCNNPCmd,
		TargetSlot:      birdSlot.Slot,
		SubjectCat:      birdSlot.SubjectCat,
		RPCOrMsgID:      birdSlot.RPCOrMsgID,
		Flags:           ZMDFlagAllowHotswap | ZMDFlagSmokeVerify,
		CompatHash32:    birdSlot.CompatHash32(),
		PayloadOffset:   ZMDHeaderSize,
		PayloadSize:     uint32(len(zmdPay)),
		DstSubOffset:    birdSlot.CmdOff,
		MaxSlotCap:      birdSlot.MaxSlotCap,
		WorkBufReq:      birdSlot.WorkBufReq,
		PayloadCRC32:    payCRC,
		MaxInferUs:      25000,
		NumInputs:       1,
		NumOutputs:      2,
		InputColorSpace: ZMDColorRGBU8Div256,
		QuantScheme:     ZMDQuantIPUFP16,
		InputScaleF32:   IPUInputScaleF32Bits,
		NumClasses:      birdSlot.NumClasses,
		NumAnchors:      birdSlot.NumAnchors,
		InTensor:        birdSlot.InputTensor,
		DisplayName:     "Bird Wave3 Parity",
		ShortTag:        "B:W3",
		Author:          "nknopen",
		ModelVer:        "1.0.0",
		NP2KEffTh:       [10]uint16{941, 941, 801, 801, 801, 801, 941, 941, 801, 801},
		RollbackPolicy:  ZMDRollbackQuarantine,
	}
	hdr.OutTensors[0] = birdSlot.OutputTensors[0]
	hdr.OutTensors[1] = birdSlot.OutputTensors[1]

	zmdHdrBytes := EncodeZMDHeader(hdr)
	if len(zmdHdrBytes) != 256 {
		t.Fatalf("EncodeZMDHeader len=%d, want 256", len(zmdHdrBytes))
	}
	le := binary.LittleEndian
	if le.Uint16(zmdHdrBytes[zmdOffs["coproc_kind"]:]) != ZMDCoprocIPUPCNNPCmd ||
		zmdHdrBytes[zmdOffs["target_slot"]] != birdSlot.Slot ||
		le.Uint32(zmdHdrBytes[zmdOffs["rpc_or_msg_id"]:]) != birdSlot.RPCOrMsgID ||
		le.Uint32(zmdHdrBytes[zmdOffs["payload_offset"]:]) != ZMDHeaderSize ||
		le.Uint32(zmdHdrBytes[zmdOffs["payload_crc32"]:]) != payCRC ||
		zmdHdrBytes[zmdOffs["num_inputs"]] != 1 ||
		le.Uint16(zmdHdrBytes[zmdOffs["in_t"]:]) != 384 ||
		le.Uint16(zmdHdrBytes[zmdOffs["out_t"]:]) != 24 ||
		decodeCStrASCII(zmdHdrBytes[zmdOffs["display_name"]:zmdOffs["display_name"]+28]) != "Bird Wave3 Parity" ||
		le.Uint16(zmdHdrBytes[zmdOffs["np2k_eff_th"]:]) != 941 ||
		zmdHdrBytes[zmdOffs["rollback_policy"]] != ZMDRollbackQuarantine ||
		le.Uint32(zmdHdrBytes[zmdOffs["header_crc32"]:]) != crc32.ChecksumIEEE(zmdHdrBytes[:0xFC]) {
		t.Fatal("EncodeZMDHeader wire offsets diverge from mod_af_model.h _Static_asserts")
	}
	zmdPkg := append(zmdHdrBytes, zmdPay...)
	parsedZMD, err := ParseZMD(zmdPkg)
	if err != nil || !parsedZMD.Valid || parsedZMD.Header.DisplayName != "Bird Wave3 Parity" {
		t.Fatalf("ParseZMD round-trip failed: valid=%v errs=%v err=%v", parsedZMD.Valid, parsedZMD.Errors, err)
	}
}

// ============================================================================
// 5. Gyroflow .GCSV v1.3 IMX609 All-23 Readout Modes & Omitted Readout Parity
// ============================================================================

func TestWave3GyroflowGCSVAll23ReadoutModes(t *testing.T) {
	gyroC := wave3ReadFirmwareFile(t, "mod_gyro.c")
	cleanC := wave3StripCComments(gyroC)

	// 5A. Parse mod_gyro.c to verify all 23 IMX609 ctx_m modes (0..22) exist in
	// gyro_mode_readout_us_static and mod_gyro_readout_time_us and emit exact GCSV v1.3 headers.
	reStaticFn := regexp.MustCompile(`gyro_mode_readout_us_static\s*\([^)]*\)\s*\{([\s\S]*?)\n\}`)
	staticMatch := reStaticFn.FindStringSubmatch(cleanC)
	if staticMatch == nil {
		t.Fatal("missing gyro_mode_readout_us_static in mod_gyro.c")
	}
	reDynFn := regexp.MustCompile(`u32\s+mod_gyro_readout_time_us\s*\([^)]*\)\s*\{([\s\S]*?)\n\}`)
	dynMatch := reDynFn.FindStringSubmatch(cleanC)
	if dynMatch == nil {
		t.Fatal("missing mod_gyro_readout_time_us in mod_gyro.c")
	}

	// Parse case N: ... return XXXXu; in gyro_mode_readout_us_static.
	reStaticClause := regexp.MustCompile(`((?:case\s+[0-9]+u?\s*:\s*)+)return\s+([0-9]+)u?\s*;`)
	reCaseNum := regexp.MustCompile(`case\s+([0-9]+)u?\s*:`)
	staticReadoutUs := make(map[int]uint32)
	for _, cl := range reStaticClause.FindAllStringSubmatch(staticMatch[1], -1) {
		usVal, err := strconv.ParseUint(cl[2], 10, 32)
		if err != nil {
			t.Fatalf("parse static readout us %q: %v", cl[2], err)
		}
		for _, cm := range reCaseNum.FindAllStringSubmatch(cl[1], -1) {
			mIdx, _ := strconv.Atoi(cm[1])
			staticReadoutUs[mIdx] = uint32(usVal)
		}
	}
	// Parse case N: ... trow = T; act_h = H; row_mult = R; break; in mod_gyro_readout_time_us.
	reDynClause := regexp.MustCompile(`((?:case\s+[0-9]+u?\s*:\s*)+)trow\s*=\s*([0-9]+)u?\s*;\s*act_h\s*=\s*([0-9]+)u?\s*;\s*row_mult\s*=\s*([0-9]+)u?\s*;`)
	type dynGeom struct {
		trow, actH, rowMult uint32
	}
	dynModes := make(map[int]dynGeom)
	for _, cl := range reDynClause.FindAllStringSubmatch(dynMatch[1], -1) {
		trow, _ := strconv.ParseUint(cl[2], 10, 32)
		actH, _ := strconv.ParseUint(cl[3], 10, 32)
		rm, _ := strconv.ParseUint(cl[4], 10, 32)
		for _, cm := range reCaseNum.FindAllStringSubmatch(cl[1], -1) {
			mIdx, _ := strconv.Atoi(cm[1])
			dynModes[mIdx] = dynGeom{uint32(trow), uint32(actH), uint32(rm)}
		}
	}
	for m := 0; m < 23; m++ {
		if staticReadoutUs[m] == 0 {
			t.Fatalf("IMX609 ctx_m=%d missing from mod_gyro.c:gyro_mode_readout_us_static", m)
		}
		if _, ok := dynModes[m]; !ok {
			t.Fatalf("IMX609 ctx_m=%d missing from mod_gyro.c:mod_gyro_readout_time_us", m)
		}
	}

	// Verify exact C integer formula (act_h * hmax + denom/2) / (row_mult * 72) produces all 15 key readout times.
	calcReadoutUs := func(actH, hmax, rowMult uint32) uint32 {
		denom := rowMult * 72
		return (actH*hmax + (denom >> 1)) / denom
	}
	formatUsAsMs := func(us uint32) string {
		return fmt.Sprintf("%d.%03d", us/1000, us%1000)
	}
	// Verify every C static fallback mode matches its expected ms string.
	expectedStaticSet := map[string]bool{}
	for m := 0; m < 23; m++ {
		expectedStaticSet[formatUsAsMs(staticReadoutUs[m])] = true
	}
	for _, s := range []string{"3.733", "15.442", "14.448", "11.175", "5.791", "4.886", "9.433", "6.720", "3.728", "0.260"} {
		if !expectedStaticSet[s] {
			t.Fatalf("expected C static readout %s ms not produced by mod_gyro.c 23-mode table", s)
		}
	}
	// Verify dynamic SZ_Info HMAX / OpenGate Slot-5 uncrop readout derivations match mod_gyro.c formula.
	dynChecks := []struct {
		label            string
		actH, hmax, mult uint32
		wantStr          string
	}{
		{"8.3K_16:9_Safe_HMAX848", 4644, 848, 4, "13.674"},
		{"8.3K_16:9_Fast_HMAX808", 4644, 808, 4, "13.029"},
		{"Slot5_OG_Uncrop_HMAX896", 5504, 896, 4, "17.124"},
		{"5.4K_DX32_Safe_HMAX848", 3592, 848, 4, "10.576"},
		{"5.4K_DX32_Fast_HMAX808", 3592, 808, 4, "10.078"},
	}
	for _, dc := range dynChecks {
		if got := formatUsAsMs(calcReadoutUs(dc.actH, dc.hmax, dc.mult)); got != dc.wantStr {
			t.Fatalf("dynamic readout %s = %s ms, want %s ms", dc.label, got, dc.wantStr)
		}
	}

	// Verify mod_gyro.c emits exact Gyroflow .GCSV v1.3 boilerplate keys.
	for _, tok := range []string{
		`"GYROFLOW IMU LOG\n"`,
		`"version,1.3\n"`,
		`"id,Nikon_Z8_v312\n"`,
		`"orientation,XYZ\n"`,
		`"frame_readout_time,"`,
		`"tscale,0.000001\n"`,
		`"gscale,0.00001\n"`,
		`"ascale,0.00006103515625\n"`,
		`"t,gx,gy,gz,ax,ay,az\n"`,
	} {
		if !strings.Contains(gyroC, tok) {
			t.Fatalf("mod_gyro.c missing expected GCSV v1.3 emission token %s", tok)
		}
	}

	// 5B. Validate realistic Gyroflow .GCSV v1.3 samples for all 15 key IMX609
	// frame_readout_time values plus omitted frame_readout_time through ValidateGyroflowGCSV.
	gcsvCases := []struct {
		name       string
		readoutStr string // empty => omitted frame_readout_time
		wantMs     float64
	}{
		{"fx_still_stacked_3.733", "3.733", 3.733},
		{"fx_8k32_opengate_15.442", "15.442", 15.442},
		{"fx_8k169_stock_14.448", "14.448", 14.448},
		{"fx_8k169_safe848_13.674", "13.674", 13.674},
		{"fx_8k169_fast808_13.029", "13.029", 13.029},
		{"fx_slot5_og5060_17.124", "17.124", 17.124},
		{"dx_5k32_stock_11.175", "11.175", 11.175},
		{"dx_5k32_safe848_10.576", "10.576", 10.576},
		{"dx_5k32_fast808_10.078", "10.078", 10.078},
		{"fx_4k32_bin_5.791", "5.791", 5.791},
		{"fx_4k169_bin_4.886", "4.886", 4.886},
		{"dx_5k169_9.433", "9.433", 9.433},
		{"crop23x_4k120_6.720", "6.720", 6.720},
		{"lv_2k8_hs_3.728", "3.728", 3.728},
		{"cal_flicker_0.260", "0.260", 0.260},
		{"omitted_readout_time", "", 0},
	}

	buildGCSV := func(readoutStr string) []byte {
		lines := []string{
			"GYROFLOW IMU LOG",
			"version,1.3",
			"id,Nikon_Z8_v312",
			"orientation,XYZ",
		}
		if readoutStr != "" {
			lines = append(lines, "frame_readout_time,"+readoutStr)
		}
		lines = append(lines,
			"note,mode=video;lens_mm=50.0;fps=200.00;ibis_comp=1;src=BVR_D0+IIM42351",
			"tscale,0.000001",
			"gscale,0.00001",
			"ascale,0.00006103515625",
			"t,gx,gy,gz,ax,ay,az",
			"2500,120,-85,42,-12,35,16380",
			"7500,135,-70,38,-10,32,16384",
			"12500,90,-65,20,-15,28,16378",
			"17500,-40,15,-12,-8,40,16386",
			"22500,-110,60,-30,-11,30,16382",
			"27500,0,10,5,-9,33,16384",
			"",
		)
		return []byte(strings.Join(lines, "\n"))
	}

	for _, tc := range gcsvCases {
		t.Run(tc.name, func(t *testing.T) {
			sum, err := ValidateGyroflowGCSV(buildGCSV(tc.readoutStr))
			if err != nil {
				t.Fatalf("ValidateGyroflowGCSV(%s) unexpected error: %v", tc.name, err)
			}
			if sum.Version != "1.3" || sum.ID != "Nikon_Z8_v312" || sum.Orientation != "XYZ" {
				t.Fatalf("unexpected header metadata: %+v", sum)
			}
			if !sum.HasAccel || sum.SampleCount != 6 {
				t.Fatalf("unexpected sample stats: accel=%v count=%d", sum.HasAccel, sum.SampleCount)
			}
			if !sum.SyncOK || strings.Contains(sum.SyncStatus, "WARN") {
				t.Fatalf("expected SyncOK=true with zero warnings, got sync_ok=%v status=%q", sum.SyncOK, sum.SyncStatus)
			}
			if math.Abs(sum.SampleRateHz-200.0) > 1e-6 {
				t.Fatalf("SampleRateHz=%v, want 200.0", sum.SampleRateHz)
			}

			gotStr, hasKey := sum.Metadata["frame_readout_time"]
			if tc.readoutStr == "" {
				if hasKey {
					t.Fatalf("expected omitted frame_readout_time, got %q", gotStr)
				}
				return
			}
			if !hasKey || gotStr != tc.readoutStr {
				t.Fatalf("Metadata[frame_readout_time]=(%q, %v), want (%q, true)", gotStr, hasKey, tc.readoutStr)
			}
			gotVal, perr := strconv.ParseFloat(gotStr, 64)
			if perr != nil || math.Abs(gotVal-tc.wantMs) > 1e-9 {
				t.Fatalf("parsed frame_readout_time=%v (err=%v), want %v", gotVal, perr, tc.wantMs)
			}
		})
	}
}

// ============================================================================
// 6. Non-Monotonic AE BKT Step LUT & f3 Playback BKT Safety Guard Parity
// ============================================================================

func TestWave3BKTNonMonotonicLUTParity(t *testing.T) {
	modH := wave3ReadFirmwareFile(t, "nknmod_abi.h")
	pbH := wave3ReadFirmwareFile(t, "mod_pb_classify.h")
	pbC := wave3ReadFirmwareFile(t, "mod_pb_classify.c")
	defs := wave3MergeDefs(modH, pbH)

	// Parse g_bkt_step_6th_lut[12] from mod_pb_classify.c.
	got6th := wave3ParseCUintArray(t, pbC, "g_bkt_step_6th_lut", defs)
	want6th := []uint64{2, 3, 4, 6, 12, 18, 8, 9, 10, 14, 15, 16}
	if len(got6th) != len(want6th) {
		t.Fatalf("g_bkt_step_6th_lut len=%d, want %d", len(got6th), len(want6th))
	}
	for i := range want6th {
		if got6th[i] != want6th[i] {
			t.Fatalf("g_bkt_step_6th_lut[%d]=%d, want %d (1/6 EV)", i, got6th[i], want6th[i])
		}
	}
	// Explicitly assert the Nikon KV 0x0700067F non-monotonic drop at index 5->6 (3.0 EV -> 1.3 EV).
	if !(got6th[5] == 18 && got6th[6] == 8 && got6th[6] < got6th[5]) {
		t.Fatalf("expected non-monotonic step drop at [5]=18 -> [6]=8, got %v", got6th)
	}

	// Verify matching tenths-EV display LUT g_bkt_step_tenths_lut[12].
	gotTenths := wave3ParseCUintArray(t, pbC, "g_bkt_step_tenths_lut", defs)
	wantTenths := []uint64{3, 5, 7, 10, 20, 30, 13, 15, 17, 23, 25, 27}
	if len(gotTenths) != len(wantTenths) {
		t.Fatalf("g_bkt_step_tenths_lut len=%d, want %d", len(gotTenths), len(wantTenths))
	}
	for i := range wantTenths {
		if gotTenths[i] != wantTenths[i] {
			t.Fatalf("g_bkt_step_tenths_lut[%d]=%d, want %d", i, gotTenths[i], wantTenths[i])
		}
		// Exact round(6th * 10 / 6) check across all 12 entries.
		if rounded := (got6th[i]*10 + 3) / 6; rounded != gotTenths[i] {
			t.Fatalf("step[%d]: round(%d*10/6)=%d != tenths_lut=%d", i, got6th[i], rounded, gotTenths[i])
		}
	}

	// Verify Pixel Shift shot-count LUT {4, 8, 16, 32}.
	gotPxs := wave3ParseCUintArray(t, pbC, "g_pxs_shots_lut", defs)
	wantPxs := []uint64{4, 8, 16, 32}
	if len(gotPxs) != len(wantPxs) {
		t.Fatalf("g_pxs_shots_lut len=%d, want %d", len(gotPxs), len(wantPxs))
	}
	for i := range wantPxs {
		if gotPxs[i] != wantPxs[i] {
			t.Fatalf("g_pxs_shots_lut[%d]=%d, want %d", i, gotPxs[i], wantPxs[i])
		}
	}

	// Verify f3 Playback BKT 0x0A03D79EEC & related verified Z 8 v3.12 BKT RAM VAs in mod_pb_classify.h.
	vaChecks := []struct {
		name string
		want uint64
	}{
		{"Z8_RAM_F3_PB_BKT_VA", 0x0000000A03D79EEC},
		{"Z8_RAM_F2_BKT_ROLE_VA", 0x0000000A03D79EDC},
		{"Z8_RAM_F6_BTN_HOLD_VA", 0x0000000A03D6C888},
		{"Z8_RAM_BKT_STEP_VA", 0x0000000A03D484B4},
		{"Z8_RAM_BKT_ACTIVE_VA", 0x0000000A03D7C7B8},
		{"Z8_RAM_BKT_REM_VA", 0x0000000A03D7428C},
		{"Z8_RAM_BKT_SET_VA", 0x0000000A03D484AC},
		{"Z8_RAM_BKT_SHOTS_VA", 0x0000000A03D484B0},
		{"Z8_RAM_BKT_ORDER_VA", 0x0000000A03D6C794},
		{"Z8_SW0_BKT_MASK", 0x00800000},
		{"Z8_F2_BKT_DEFAULT_ROLE", 36},
	}
	for _, vc := range vaChecks {
		if got := wave3RequireDefineU64(t, defs, vc.name); got != vc.want {
			t.Fatalf("%s=0x%x, want 0x%x", vc.name, got, vc.want)
		}
	}
	if !strings.Contains(pbC, "Z8_RAM_F3_PB_BKT_VA") || !strings.Contains(pbC, "out->pb_bkt_safe") {
		t.Fatal("mod_pb_classify.c missing Z8_RAM_F3_PB_BKT_VA / pb_bkt_safe guard")
	}
}
