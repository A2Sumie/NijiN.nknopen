// Package sappbundle resolves built-in EXPEED 7 SAPPLED.BIN rescue payloads
// either from build-time embedded resources (-tags embed_sapp) or from
// adjacent application bundle/distribution directories, so card staging and
// verification require zero manual file browsing.
package sappbundle

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nknopen/internal/sappimg"
)

// GenericProfiles lists the built-in experimental read-only SAPP profiles for
// unknown/future EXPEED 7 bodies (CFexpress 0x840200000, CFexpress 0x800200000,
// and SD-only 0x840200000).
var GenericProfiles = []string{"GENERIC-CFB", "GENERIC-CFB-LO", "GENERIC-SD"}

// CanonicalFileName returns the packaged filename for an EXPEED 7 model or
// experimental generic profile (e.g. "Z8" -> "nknboot-z8-SAPPLED.BIN",
// "generic-cfb" -> "nknboot-generic-cfb-SAPPLED.BIN").
func CanonicalFileName(model string) (string, string, bool) {
	q := strings.TrimSpace(model)
	if m, ok := sappimg.ModelByName(q); ok {
		return m.Name, fmt.Sprintf("nknboot-%s-SAPPLED.BIN", strings.ToLower(m.Name)), true
	}
	switch strings.ToLower(q) {
	case "generic-cfb", "cfb", "unknown-cfb":
		return "GENERIC-CFB", "nknboot-generic-cfb-SAPPLED.BIN", true
	case "generic-cfb-lo", "cfb-lo", "unknown-cfb-lo", "zr-generic":
		return "GENERIC-CFB-LO", "nknboot-generic-cfb-lo-SAPPLED.BIN", true
	case "generic-sd", "sd", "unknown-sd":
		return "GENERIC-SD", "nknboot-generic-sd-SAPPLED.BIN", true
	}
	return "", "", false
}

// BuildCustom loads a built-in read-only generic SAPP profile ("cfb", "cfb-lo",
// or "sd") and patches header byte 0x1525 to disc (0x01..0xFF) without needing
// a cross-compiler.
func BuildCustom(profile string, disc uint8) ([]byte, string, sappimg.HeaderInfo, error) {
	canon, _, ok := CanonicalFileName(profile)
	if !ok || !strings.HasPrefix(canon, "GENERIC-") {
		return nil, "", sappimg.HeaderInfo{}, fmt.Errorf("sappbundle: unknown generic profile %q (expected generic-cfb, generic-cfb-lo, or generic-sd)", profile)
	}
	base, src, _, err := Load("builtin:" + canon)
	if err != nil {
		return nil, "", sappimg.HeaderInfo{}, err
	}
	patched, info, err := sappimg.PatchCustomSAPP(base, disc)
	if err != nil {
		return nil, "", sappimg.HeaderInfo{}, err
	}
	return patched, fmt.Sprintf("%s[disc=0x%02x]", src, disc), info, nil
}

// Load resolves a SAPP payload from either:
//  1. An explicit existing file path on disk, or
//  2. A model selector ("Z8", "Z9", "Z6III", "Zf", "Z5II", "Z50II", "ZR",
//     optionally prefixed with "builtin:"), served from embedded payloads or
//     adjacent Resources/dist directories.
func Load(spec string) (data []byte, source string, modelName string, err error) {
	raw := strings.TrimSpace(spec)
	if raw == "" {
		raw = "Z8"
	}

	if !strings.HasPrefix(strings.ToLower(raw), "builtin:") {
		if ok, data, src, mName, ierr := tryLoadInternalProfile(raw); ok {
			return data, src, mName, ierr
		}
		if st, statErr := os.Stat(raw); statErr == nil && !st.IsDir() {
			b, readErr := os.ReadFile(raw)
			if readErr != nil {
				return nil, "", "", fmt.Errorf("sappbundle: read %s: %w", raw, readErr)
			}
			return b, raw, "", nil
		}
	}

	modelQuery := raw
	if strings.HasPrefix(strings.ToLower(modelQuery), "builtin:") {
		modelQuery = strings.TrimSpace(modelQuery[len("builtin:"):])
	}
	canonModel, fileName, ok := CanonicalFileName(modelQuery)
	if !ok {
		return nil, "", "", fmt.Errorf("sappbundle: %q is neither an existing file nor a known EXPEED 7 model/profile (Z8/Z9/Z6III/Zf/Z5II/Z50II/ZR/generic-cfb/generic-cfb-lo/generic-sd)", spec)
	}

	if b, found := embeddedPayload(fileName); found && len(b) > 0 {
		cp := make([]byte, len(b))
		copy(cp, b)
		return cp, "embedded:" + fileName, canonModel, nil
	}

	if path, found := findOnDisk(fileName); found {
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, "", "", fmt.Errorf("sappbundle: read %s: %w", path, readErr)
		}
		return b, path, canonModel, nil
	}

	return nil, "", "", fmt.Errorf("sappbundle: bundled payload %s for %s not found (rebuild with scripts/build_macos.sh or place %s beside executable)", fileName, canonModel, fileName)
}

// AvailableModels returns all EXPEED 7 model codes whose bundled SAPP payload
// is currently resolvable (embedded or on disk).
func AvailableModels() []string {
	var out []string
	for _, m := range sappimg.Models {
		_, fname, ok := CanonicalFileName(m.Name)
		if !ok {
			continue
		}
		if _, found := embeddedPayload(fname); found {
			out = append(out, m.Name)
			continue
		}
		if _, found := findOnDisk(fname); found {
			out = append(out, m.Name)
		}
	}
	return out
}

func findOnDisk(fileName string) (string, bool) {
	var dirs []string
	if envDir := strings.TrimSpace(os.Getenv("NKNOPEN_SAPP_DIR")); envDir != "" {
		dirs = append(dirs, envDir)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		dirs = append(dirs,
			filepath.Join(exeDir, "..", "Resources"),
			exeDir,
			filepath.Join(exeDir, "sapp"),
		)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		dirs = append(dirs, filepath.Join(cwd, "dist"), filepath.Join(cwd, "dist", "nknboot"), cwd)
	}
	for _, d := range dirs {
		cand := filepath.Join(d, fileName)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, true
		}
	}
	return "", false
}
