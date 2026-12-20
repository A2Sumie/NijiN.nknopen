// SPDX-License-Identifier: Apache-2.0
// Package fwunpack implements clean-room key loading, local padding-frequency
// XOR table recovery, and transparent module extraction for legacy Nikon
// firmware containers (e.g. Z 8 / Z 9 .bin update packages).
//
// Zero Nikon firmware bytes and zero key tables are stored in this repository
// or compiled into any binary; keys follow the external key.json distribution
// model (compatible with key.json files containing T1/T2/T3 hex tables and
// SHA-256 self_check digests).
package fwunpack

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// EnvKeyPath selects an explicit external key.json file.
const EnvKeyPath = "NKNOPEN_FW_KEY"

// EnvFirmwareDir points to a local directory of official legacy Nikon .bin
// packages used for on-demand local key recovery when no key.json is cached.
const EnvFirmwareDir = "NKNOPEN_FW_DIR"

// Sentinel errors returned by key loading and firmware unpacking.
var (
	ErrKeyNotFound      = errors.New("fwunpack: firmware XOR key file (key.json) not found")
	ErrBadKeyFile       = errors.New("fwunpack: invalid key.json")
	ErrNotLegacyPackage = errors.New("fwunpack: not a legacy Nikon firmware container")
	ErrNewerScheme      = errors.New("fwunpack: newer Nikon firmware container scheme (space label at 0x260) is unsupported")
	ErrBadContainer     = errors.New("fwunpack: invalid decrypted firmware container or CRC mismatch")
	ErrModuleNotFound   = errors.New("fwunpack: requested firmware module not found in package")
	ErrIncompleteCover  = errors.New("fwunpack: supplied firmware images do not cover all 256 T3 padding blocks")
)

// KeyTables holds the three 256-byte XOR stream tables used by legacy Nikon
// firmware packages (repeating every 16 MiB).
type KeyTables struct {
	T1     [256]byte
	T2     [256]byte
	T3     [256]byte
	Source string
}

// KeyFileJSON mirrors the standard external key.json schema.
type KeyFileJSON struct {
	Scheme      string            `json:"scheme,omitempty"`
	BodyOffset  int               `json:"body_offset,omitempty"`
	PeriodBytes int               `json:"period_bytes,omitempty"`
	T1          string            `json:"T1"`
	T2          string            `json:"T2"`
	T3          string            `json:"T3"`
	Sources     []KeySourceEntry  `json:"sources,omitempty"`
	GeneratedAt string            `json:"generated_at,omitempty"`
	SelfCheck   map[string]string `json:"self_check,omitempty"`
}

// KeySourceEntry records one input firmware image used during local key recovery.
type KeySourceEntry struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// DefaultKeyCachePath returns the canonical user-local cache path for key.json.
func DefaultKeyCachePath() (string, error) {
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "nknopen", "key.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "nknopen", "key.json"), nil
}

// CandidateKeyPaths returns the ordered search list for external key.json
// discovery (explicit path -> NKNOPEN_FW_KEY -> user config dirs -> beside
// firmware file -> beside executable).
func CandidateKeyPaths(explicitKeyPath, firmwarePath string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}

	if explicitKeyPath != "" {
		add(explicitKeyPath)
		return out
	}

	if envP := strings.TrimSpace(os.Getenv(EnvKeyPath)); envP != "" {
		add(envP)
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(filepath.Join(home, ".config", "nknopen", "key.json"))
		if runtime.GOOS == "darwin" {
			add(filepath.Join(home, "Library", "Application Support", "nknopen", "key.json"))
		}
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		add(filepath.Join(cfgDir, "nknopen", "key.json"))
	}

	if firmwarePath != "" {
		fwDir := filepath.Dir(firmwarePath)
		add(filepath.Join(fwDir, "key.json"))
		parent := filepath.Dir(fwDir)
		if parent != fwDir {
			add(filepath.Join(parent, "key.json"))
		}
	}

	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		add(filepath.Join(exeDir, "key.json"))
		if runtime.GOOS == "darwin" && strings.Contains(exeDir, ".app/Contents/") {
			// Also check sibling beside the .app bundle.
			if idx := strings.Index(exeDir, ".app/Contents/"); idx > 0 {
				bundleDir := filepath.Dir(exeDir[:idx+4])
				add(filepath.Join(bundleDir, "key.json"))
			}
		}
	}

	return out
}

// LoadKeyFile loads and validates a key.json file (including its SHA-256
// self_check entries when present).
func LoadKeyFile(path string) (KeyTables, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return KeyTables{}, fmt.Errorf("%w: %v", ErrBadKeyFile, err)
	}
	return ParseKeyFileBytes(raw, path, false)
}

// SaveKeyFile serializes KeyTables into the standard external key.json schema
// with SHA-256 self_check digests using atomic 0600 temp-file writes.
func SaveKeyFile(path string, k KeyTables, sources []KeySourceEntry, generatedAt string) error {
	return saveKeyFileAtomic(path, k, sources, generatedAt)
}

// ResolveKey locates an external key.json using the standard 5-tier precedence
// (flag -> env -> local cache -> default HTTPS A2Sumie/NijiN.nknvolatile -> local BYOK recovery).
func ResolveKey(explicitKeyPath, firmwarePath string) (KeyTables, error) {
	return ResolveKeyWithOptions(explicitKeyPath, firmwarePath, VolatileOptions{})
}

// ResolveKeyWithOptions locates key.json according to exact precedence:
//  1. explicit CLI flag (explicitKeyPath)
//  2. explicit env (NKNOPEN_FW_KEY)
//  3. local user cache & sibling paths (~/.config/nknopen/key.json, etc.)
//  4. default HTTPS fetch from A2Sumie/NijiN.nknvolatile (or --volatile-url / NKNOPEN_VOLATILE_URL;
//     validates SHA-256 self_check and auto-caches mode 0600; skipped if --offline / NKNOPEN_OFFLINE=1)
//  5. automatic local BYOK recovery from firmwarePath's dir or NKNOPEN_FW_DIR.
func ResolveKeyWithOptions(explicitKeyPath, firmwarePath string, opts VolatileOptions) (KeyTables, error) {
	if strings.TrimSpace(explicitKeyPath) != "" {
		if st, err := os.Stat(explicitKeyPath); err != nil || st.IsDir() {
			return KeyTables{}, fmt.Errorf("%w: %s", ErrKeyNotFound, explicitKeyPath)
		}
		return LoadKeyFile(explicitKeyPath)
	}

	// Tier 2: Explicit environment variable NKNOPEN_FW_KEY.
	if envP := strings.TrimSpace(os.Getenv(EnvKeyPath)); envP != "" {
		if st, err := os.Stat(envP); err == nil && !st.IsDir() {
			return LoadKeyFile(envP)
		}
	}

	// Tier 3: Local user cache & sibling paths.
	var cacheCands []string
	if cp := strings.TrimSpace(opts.KeyCachePath); cp != "" {
		cacheCands = []string{cp}
	} else {
		cacheCands = CandidateKeyPaths("", firmwarePath)
	}
	for _, p := range cacheCands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return LoadKeyFile(p)
		}
	}

	// Tier 4: Remote HTTPS fetch from A2Sumie/NijiN.nknvolatile (with SHA-256 self_check + 0600 auto-cache).
	if !opts.EffectiveOffline() {
		if k, savedTo, err := FetchVolatileKey(opts); err == nil {
			if savedTo != "" {
				k.Source = k.Source + " (cached:" + savedTo + ")"
			}
			return k, nil
		}
	}

	// Tier 5: Opportunistic local BYOK recovery from official .bin images in firmwarePath's dir or NKNOPEN_FW_DIR.
	var tryDirs []string
	if firmwarePath != "" {
		tryDirs = append(tryDirs, filepath.Dir(firmwarePath))
	}
	if envDir := strings.TrimSpace(os.Getenv(EnvFirmwareDir)); envDir != "" {
		tryDirs = append(tryDirs, envDir)
	}
	for _, dir := range tryDirs {
		if res, err := ExtractKeyFromDir(dir); err == nil {
			cachePath := strings.TrimSpace(opts.KeyCachePath)
			if cachePath == "" {
				if cp, cerr := DefaultKeyCachePath(); cerr == nil {
					cachePath = cp
				}
			}
			if cachePath != "" {
				if serr := SaveKeyFile(cachePath, res.Key, res.Sources, res.GeneratedAt); serr == nil {
					res.Key.Source = cachePath + " (auto-recovered)"
					return res.Key, nil
				}
			}
			res.Key.Source = "auto-recovered:" + dir
			return res.Key, nil
		}
	}

	cacheHint := "~/.config/nknopen/key.json"
	if p, err := DefaultKeyCachePath(); err == nil {
		cacheHint = p
	}
	return KeyTables{}, fmt.Errorf(
		"%w (place external key.json at %s, set %s, allow HTTPS fetch from %s, or run `nknopen sapp fw-key-extract --dir <official-bins-dir>`)",
		ErrKeyNotFound, cacheHint, EnvKeyPath, ResolveVolatileBaseURL(opts.VolatileURL),
	)
}
