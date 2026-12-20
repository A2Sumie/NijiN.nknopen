// SPDX-License-Identifier: Apache-2.0
// Clean-room, zero-key, zero-Nikon-bytes Nikon Z 8 v3.12 firmware container
// repacker, BYOK outer SHA-1 authenticator, surgical Cave #0 ml_stub patcher,
// stock reverter, and exact byte-diff verifier.
//
// Zero XOR tables, zero authentication constants, and zero Nikon firmware bytes
// are embedded in this source file. Both the 3-table XOR stream and the 8-byte
// outer SHA-1 authentication suffix are supplied externally or derived on-demand
// directly from the caller's own official Z_8_0312.bin image.
package fwunpack

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

var crc16XMODEMTable [256]uint16

func init() {
	for i := 0; i < 256; i++ {
		c := uint16(i) << 8
		for b := 0; b < 8; b++ {
			if c&0x8000 != 0 {
				c = (c << 1) ^ 0x1021
			} else {
				c <<= 1
			}
		}
		crc16XMODEMTable[i] = c
	}
}

func crc16XMODEMFast(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = (crc << 8) ^ crc16XMODEMTable[byte(crc>>8)^b]
	}
	return crc
}

const (
	// EnvZ8AuthAppend provides an explicit 8-byte hex outer SHA-1 auth suffix.
	EnvZ8AuthAppend = "NKNOPEN_Z8_AUTH_APPEND"
	// EnvZ8AuthConfig points to a JSON file containing {"auth_append": "<16-hex>"}.
	EnvZ8AuthConfig = "NKNOPEN_Z8_AUTH_CONFIG"

	// Verified Nikon Z 8 v3.12 container geometry (body-relative offsets).
	Z8V312PackageBytes = 99051117
	Z8V312BodyBytes    = Z8V312PackageBytes - headerSize // 99051085
	Z8V312DirCount     = 5
	Z8V312DirSize      = 208
	Z8V312EGIndex      = 2
	Z8V312EGDirOff     = 48 + Z8V312EGIndex*32 // 112 (body-relative)

	// Single-file Z 8 v3.11/v3.12 XOR recovery anchors (body-relative).
	// Zero-filled 64 KiB plane inside EG (EG +0xA81F2C) and embedded 256B C table (EG +0x3F63EB0).
	Z8ZeroWindowOff = 0x00B10000
	Z8EmbeddedCOff  = 0x03FF1F84

	// Verified Nikon Z 8 v3.12 EG (sec2) Cave #0 hook & version offsets (EG-relative).
	Z8V312EGBaseVA       = 0x40160000
	Z8V312Cave0VA        = 0x40196000
	Z8V312Cave0Offset    = Z8V312Cave0VA - Z8V312EGBaseVA // 0x00036000
	Z8V312Cave0Limit     = 0x00001000                     // 4096 bytes
	Z8V312HookVA         = 0x40D6AFB8
	Z8V312HookOffset     = Z8V312HookVA - Z8V312EGBaseVA // 0x00C0AFB8
	Z8V312HookStockOp    = 0x97D06B72                    // bl 0x40185d80 (ext_tsk)
	Z8V312HookPatchOp    = 0x97D0AC12                    // bl 0x40196000 (Cave #0 ml_stub)
	Z8V312PubVerOffset   = 0x00EB2A64                    // 0xEB29FC + 104 (12B MOVZ/MOVK/MOVZ triplet)
	Z8V312RuntimeIDOff   = 0x014EAA90                    // 8B "NN.NN.tt"
	Z8V312TrailerBackOff = 11                            // len(eg)-11 .. len(eg)-3 ("NN.NN.tt")
	Z8V312EGRawLen       = 81807709
	Z8V312EGCRCLen       = Z8V312EGRawLen + 2 // 81807711

	// Verified Nikon Z 8 v3.12 strict whitelist digests (SHA-256, zero firmware bytes).
	Z8V312OuterContextHex   = "196c6c7571a444b0b829e868"
	Z8V312Mod0EX2070SHA256  = "4b7ea2ea40360717ceffd3d8db6fe48f5fae9d5c13b69632dc750bdc41b571c2"
	Z8V312Mod1TPJ01SHA256   = "689f80feb0d271d73ac719e0c5872cfc0dac643097e528b6a1b156d4c55efe1a"
	Z8V312Mod3VR2070SHA256  = "30e363077655f9936894fdc00104263eac4a33892e621199f84bf8f4cecea3bb"
	Z8V312Mod4LI2070SHA256  = "1cbb7be91dae818d352c038fda844399c0afa606c613ccd3ed336a06bf60ba63"
	Z8V312CanonicalEGSHA256 = "1275a8dbfe6d5f190c13f8cf813f48ea5efc0b3d75124010316464ac3bc77288"

	z8AuthSeedBack = 24
)

var (
	// ErrAuthFailed indicates outer SHA-1(body || K8) verification or BYOK derivation failed.
	ErrAuthFailed = errors.New("fwunpack: outer SHA-1 authentication failed")
	// ErrPatchRejected indicates input compatibility, version/tag, or post-patch verification failed.
	ErrPatchRejected = errors.New("fwunpack: Z 8 firmware patch rejected")
)

// Z8ModuleSpec describes one expected module slot inside a Z 8 v3.12 container.
type Z8ModuleSpec struct {
	Name   string // empty string denotes the EG slot (validated via eg2070_NNNNtt.bi)
	Offset uint32
	Length uint32
	SHA256 string // required lowercase hex SHA-256 for untouched modules
}

// Z8PackageLayout parameterizes the container, whitelist hashes, and EG offsets
// so both the real Z 8 v3.12 geometry and compact synthetic test fixtures use
// the exact same verification code path.
type Z8PackageLayout struct {
	PackageBytes      int
	OuterContextHex   string // expected 12-byte hex of raw[20:32]
	EGIndex           int
	Modules           []Z8ModuleSpec
	CanonicalEGSHA256 string // expected SHA-256 of EG with only the 6 allowed windows zeroed
	Cave0Off          int
	Cave0Limit        int
	HookOff           int
	PubVerOff         int
	RuntimeIDOff      int
}

// DefaultZ8V312Layout returns the verified Nikon Z 8 v3.12 container layout
// with strict internal-component SHA-256 whitelist digests.
func DefaultZ8V312Layout() Z8PackageLayout {
	return Z8PackageLayout{
		PackageBytes:    Z8V312PackageBytes,
		OuterContextHex: Z8V312OuterContextHex,
		EGIndex:         Z8V312EGIndex,
		Modules: []Z8ModuleSpec{
			{Name: "ex2070_030000.bi", Offset: 208, Length: 524290, SHA256: Z8V312Mod0EX2070SHA256},
			{Name: "_tpj01_0210.bin", Offset: 524498, Length: 57346, SHA256: Z8V312Mod1TPJ01SHA256},
			{Name: "", Offset: 581844, Length: Z8V312EGCRCLen},
			{Name: "vr2070_010100.bi", Offset: 82389555, Length: 838664, SHA256: Z8V312Mod3VR2070SHA256},
			{Name: "li2070_031200.bi", Offset: 83228219, Length: 15822850, SHA256: Z8V312Mod4LI2070SHA256},
		},
		CanonicalEGSHA256: Z8V312CanonicalEGSHA256,
		Cave0Off:          Z8V312Cave0Offset,
		Cave0Limit:        Z8V312Cave0Limit,
		HookOff:           Z8V312HookOffset,
		PubVerOff:         Z8V312PubVerOffset,
		RuntimeIDOff:      Z8V312RuntimeIDOff,
	}
}

// AuthOptions configures BYOK resolution and optional caching of the 8-byte
// outer SHA-1 authentication suffix. The key value is never printed or logged.
type AuthOptions struct {
	AuthHex    string          // explicit 16-hex string (--auth-hex)
	AuthConfig string          // explicit JSON file path (--auth-config)
	SaveAuth   bool            // persist verified key to CachePath / DefaultZ8AuthCachePath() (mode 0600)
	CachePath  string          // optional override for local cache path (empty uses default search)
	Volatile   VolatileOptions // remote A2Sumie/NijiN.nknvolatile fetch & offline settings
}

// Z8EGInspection reports verified v3.12 EG identity, hook, Cave #0, and whitelist state.
type Z8EGInspection struct {
	ModuleName        string `json:"module_name"`
	EGLength          int    `json:"eg_length"`
	RuntimeIdentity   string `json:"runtime_identity"`
	TrailerIdentity   string `json:"trailer_identity"`
	PublicVersion     string `json:"public_version"`
	HookWord          uint32 `json:"hook_word"`
	HookWordHex       string `json:"hook_word_hex"`
	Cave0NonZero      int    `json:"cave0_nonzero_bytes"`
	CanonicalEGSHA256 string `json:"canonical_eg_sha256"`
	State             string `json:"state"`
}

// Z8CheckReport summarizes non-destructive inspection of a Z 8 v3.12 .bin package.
type Z8CheckReport struct {
	PackageBytes int            `json:"package_bytes"`
	KeySource    string         `json:"key_source"`
	AuthSource   string         `json:"auth_source"`
	AuthSavedTo  string         `json:"auth_saved_to,omitempty"`
	OuterSHA1OK  bool           `json:"outer_sha1_ok"`
	BodyCRC16OK  bool           `json:"body_crc16_ok"`
	WhitelistOK  bool           `json:"whitelist_ok"`
	ModuleCount  int            `json:"module_count"`
	Modules      []string       `json:"modules"`
	EG           Z8EGInspection `json:"eg"`
}

// Z8DiffWindow accounts for byte modifications inside one authorized EG region.
type Z8DiffWindow struct {
	Name         string `json:"name"`
	Offset       int    `json:"offset"`
	Length       int    `json:"length"`
	ChangedBytes int    `json:"changed_bytes"`
}

// Z8VerifyReport summarizes independent round-trip decryption, checksum/SHA-1,
// strict whitelist, untouched-module identity, and exact EG diff accounting.
type Z8VerifyReport struct {
	PackageBytes       int            `json:"package_bytes"`
	KeySource          string         `json:"key_source"`
	AuthSource         string         `json:"auth_source"`
	AuthSavedTo        string         `json:"auth_saved_to,omitempty"`
	OuterSHA1OK        bool           `json:"outer_sha1_ok"`
	BodyCRC16OK        bool           `json:"body_crc16_ok"`
	AllModuleCRCsOK    bool           `json:"all_module_crcs_ok"`
	WhitelistOK        bool           `json:"whitelist_ok"`
	EG                 Z8EGInspection `json:"eg"`
	BaselineCompared   bool           `json:"baseline_compared"`
	OuterContextMatch  bool           `json:"outer_context_match,omitempty"`
	UntouchedModulesOK bool           `json:"untouched_modules_ok,omitempty"`
	UntouchedModules   []string       `json:"untouched_modules,omitempty"`
	EGWindows          []Z8DiffWindow `json:"eg_windows,omitempty"`
	UnexpectedEGDiffs  int            `json:"unexpected_eg_diffs"`
	BaselineIdentity   string         `json:"baseline_identity,omitempty"`
	BaselineModuleName string         `json:"baseline_module_name,omitempty"`
}

// Z8PatchOptions configures surgical Cave #0 ml_stub patching or stock reversion.
type Z8PatchOptions struct {
	Version      string
	Tag          string
	KeepVersion  bool
	Upgrade      bool
	Revert       bool
	Stub         []byte
	KeyPath      string
	FirmwarePath string
	Auth         AuthOptions
}

// Z8PatchReport describes a completed and round-trip-verified patch or revert.
type Z8PatchReport struct {
	Mode             string         `json:"mode"`
	InputIdentity    string         `json:"input_identity"`
	OutputIdentity   string         `json:"output_identity"`
	InputModuleName  string         `json:"input_module_name"`
	OutputModuleName string         `json:"output_module_name"`
	StubLength       int            `json:"stub_length,omitempty"`
	KeySource        string         `json:"key_source"`
	AuthSource       string         `json:"auth_source"`
	AuthSavedTo      string         `json:"auth_saved_to,omitempty"`
	EGCRC16Hex       string         `json:"eg_crc16_hex"`
	BodyCRC16Hex     string         `json:"body_crc16_hex"`
	Verify           Z8VerifyReport `json:"verify"`
}

type z8AuthConfigJSON struct {
	AuthAppend string `json:"auth_append"`
	Note       string `json:"note,omitempty"`
}

// EncryptLegacy applies the symmetric 3-table XOR cipher to a plaintext legacy
// Nikon container, preserving the 32-byte outer header and 32-byte space label.
func EncryptLegacy(plain []byte, key KeyTables) ([]byte, error) {
	return DecryptLegacy(plain, key)
}

// RecoverZ8Tables recovers an equivalent (T1, T2, T3) XOR table factorization
// directly from a single Z 8 v3.11/v3.12 firmware package using its known
// 64 KiB all-zero window (body +0xB10000) and embedded 256-byte C table
// (body +0x3FF1F84). Callers MUST validate the recovered stream via
// ParseAndValidateBody.
func RecoverZ8Tables(raw []byte) (KeyTables, error) {
	if !IsLegacyNikonPackage(raw) {
		return KeyTables{}, ErrNotLegacyPackage
	}
	enc := raw[headerSize:]
	if len(enc) < Z8EmbeddedCOff+256 || len(enc) < Z8ZeroWindowOff+0x10000 {
		return KeyTables{}, fmt.Errorf("%w: package too short (%d bytes) for single-file Z 8 XOR recovery", ErrBadContainer, len(raw))
	}

	var k KeyTables
	z0 := enc[Z8ZeroWindowOff]
	for x := 0; x < 256; x++ {
		k.T1[x] = enc[Z8ZeroWindowOff+x] ^ z0
	}
	for y := 0; y < 256; y++ {
		k.T2[y] = enc[Z8ZeroWindowOff+256*y] ^ z0
	}
	var partial [256]byte
	for x := 0; x < 256; x++ {
		idx := Z8EmbeddedCOff + x
		partial[x] = enc[idx] ^ k.T1[idx&0xFF] ^ k.T2[(idx>>8)&0xFF]
	}
	shift := partial[(Z8ZeroWindowOff>>16)&0xFF] ^ z0
	for x := 0; x < 256; x++ {
		k.T3[x] = partial[x] ^ shift
	}
	k.Source = "recovered:z8-single-file"
	return k, nil
}

// ResolveZ8TablesAndDecrypt decrypts and CRC-validates a Z 8 legacy firmware
// package using the standard 5-tier key resolution precedence.
func ResolveZ8TablesAndDecrypt(raw []byte, firmwarePath, explicitKeyPath string) (KeyTables, []byte, []ModuleEntry, error) {
	return ResolveZ8TablesAndDecryptWithOptions(raw, firmwarePath, explicitKeyPath, VolatileOptions{})
}

// ResolveZ8TablesAndDecryptWithOptions decrypts and CRC-validates a Z 8 legacy
// firmware package according to exact precedence:
//  1. explicit CLI flag (explicitKeyPath)
//  2. explicit env (NKNOPEN_FW_KEY)
//  3. local user cache & sibling paths (~/.config/nknopen/key.json, etc.)
//  4. default HTTPS fetch from A2Sumie/NijiN.nknvolatile (SHA-256 self_check + 0600 cache;
//     skipped if --offline / NKNOPEN_OFFLINE=1)
//  5. automatic local BYOK recovery (single-file RecoverZ8Tables, then multi-file ExtractKeyFromDir).
func ResolveZ8TablesAndDecryptWithOptions(raw []byte, firmwarePath, explicitKeyPath string, opts VolatileOptions) (KeyTables, []byte, []ModuleEntry, error) {
	switch DetectPackageKind(raw) {
	case KindNewerNikonPackage:
		return KeyTables{}, nil, nil, ErrNewerScheme
	case KindLensFFPackage:
		return KeyTables{}, nil, nil, fmt.Errorf("%w: input is a LENSFF lens package", ErrNotLegacyPackage)
	case KindRawModule:
		return KeyTables{}, nil, nil, ErrNotLegacyPackage
	}

	tryKey := func(k KeyTables) ([]byte, []ModuleEntry, error) {
		plain, err := DecryptLegacy(raw, k)
		if err != nil {
			return nil, nil, err
		}
		mods, err := ParseAndValidateBody(plain[headerSize:])
		if err != nil {
			return nil, nil, err
		}
		return plain, mods, nil
	}

	// Tier 1: Explicit CLI flag (--key).
	if strings.TrimSpace(explicitKeyPath) != "" {
		k, err := LoadKeyFile(explicitKeyPath)
		if err != nil {
			return KeyTables{}, nil, nil, err
		}
		plain, mods, err := tryKey(k)
		if err != nil {
			return KeyTables{}, nil, nil, err
		}
		return k, plain, mods, nil
	}

	// Tier 2: Explicit env (NKNOPEN_FW_KEY).
	if envP := strings.TrimSpace(os.Getenv(EnvKeyPath)); envP != "" {
		if st, err := os.Stat(envP); err == nil && !st.IsDir() {
			if k, err := LoadKeyFile(envP); err == nil {
				if plain, mods, err := tryKey(k); err == nil {
					k.Source = "env:" + EnvKeyPath + ":" + envP
					return k, plain, mods, nil
				}
			}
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
			if k, err := LoadKeyFile(p); err == nil {
				if plain, mods, err := tryKey(k); err == nil {
					return k, plain, mods, nil
				}
			}
		}
	}

	// Tier 4: Default HTTPS fetch from A2Sumie/NijiN.nknvolatile (validated + 0600 auto-cached).
	if !opts.EffectiveOffline() {
		if k, savedTo, err := FetchVolatileKey(opts); err == nil {
			if plain, mods, err := tryKey(k); err == nil {
				if savedTo != "" {
					k.Source = k.Source + " (cached:" + savedTo + ")"
				}
				return k, plain, mods, nil
			}
		}
	}

	// Tier 5: Local BYOK single-file zero-window + embedded-C recovery.
	if k, err := RecoverZ8Tables(raw); err == nil {
		if plain, mods, err := tryKey(k); err == nil {
			return k, plain, mods, nil
		}
	}

	// Tier 5b: Multi-file directory recovery fallback (offline).
	offOpts := opts
	offOpts.Offline = true
	k, err := ResolveKeyWithOptions("", firmwarePath, offOpts)
	if err != nil {
		return KeyTables{}, nil, nil, err
	}
	plain, mods, err := tryKey(k)
	if err != nil {
		return KeyTables{}, nil, nil, err
	}
	return k, plain, mods, nil
}

// DefaultZ8AuthCachePath returns ~/.config/nknopen/z8_auth.json.
func DefaultZ8AuthCachePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		if cfgDir, cerr := os.UserConfigDir(); cerr == nil && strings.TrimSpace(cfgDir) != "" {
			return filepath.Join(cfgDir, "nknopen", "z8_auth.json"), nil
		}
		return "", fmt.Errorf("cannot locate user home directory: %w", err)
	}
	return filepath.Join(home, ".config", "nknopen", "z8_auth.json"), nil
}

// CandidateZ8AuthCachePaths returns ordered local cache paths for z8_auth.json.
func CandidateZ8AuthCachePaths() []string {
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
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		add(filepath.Join(home, ".config", "nknopen", "z8_auth.json"))
		if runtime.GOOS == "darwin" {
			add(filepath.Join(home, "Library", "Application Support", "nknopen", "z8_auth.json"))
		}
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		add(filepath.Join(cfgDir, "nknopen", "z8_auth.json"))
	}
	return out
}

// ParseAuthAppendHex parses an 8-byte hex authentication suffix without ever
// echoing the secret bytes into error strings.
func ParseAuthAppendHex(rawHex string) ([8]byte, error) {
	var out [8]byte
	clean := strings.TrimSpace(rawHex)
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf("%w: invalid hex encoding for 8-byte auth_append", ErrAuthFailed)
	}
	if len(b) != 8 {
		return out, fmt.Errorf("%w: auth_append must be exactly 8 bytes (got %d)", ErrAuthFailed, len(b))
	}
	copy(out[:], b)
	return out, nil
}

// LoadAuthAppendFile reads {"auth_append": "<16-hex>"} from path.
func LoadAuthAppendFile(path string) ([8]byte, error) {
	var out [8]byte
	st, err := os.Stat(path)
	if err != nil {
		return out, fmt.Errorf("%w: read auth config %s: %v", ErrAuthFailed, path, err)
	}
	if st.IsDir() {
		return out, fmt.Errorf("%w: auth config %s is a directory", ErrAuthFailed, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, fmt.Errorf("%w: read auth config %s: %v", ErrAuthFailed, path, err)
	}
	var cfg z8AuthConfigJSON
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return out, fmt.Errorf("%w: parse auth config %s: %v", ErrAuthFailed, path, err)
	}
	if strings.TrimSpace(cfg.AuthAppend) == "" {
		return out, fmt.Errorf("%w: auth config %s missing auth_append field", ErrAuthFailed, path)
	}
	return ParseAuthAppendHex(cfg.AuthAppend)
}

// SaveAuthAppendFile atomically writes an 8-byte auth_append JSON file with
// mode 0600 permissions.
func SaveAuthAppendFile(path string, k8 [8]byte, note string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	payload, err := json.MarshalIndent(z8AuthConfigJSON{
		AuthAppend: hex.EncodeToString(k8[:]),
		Note:       note,
	}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".z8_auth.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ComputeOuterSHA1 computes SHA1(body || k8), the 20-byte Nikon outer digest.
func ComputeOuterSHA1(body []byte, k8 [8]byte) [sha1.Size]byte {
	h := sha1.New()
	_, _ = h.Write(body)
	_, _ = h.Write(k8[:])
	var sum [sha1.Size]byte
	h.Sum(sum[:0])
	return sum
}

func sha1IVNeedleLE() [8]byte {
	// Standard FIPS 180-4 SHA-1 initial state words H0, H1 in little-endian.
	var iv [8]byte
	binary.LittleEndian.PutUint32(iv[0:4], 0x67452301)
	binary.LittleEndian.PutUint32(iv[4:8], 0xEFCDAB89)
	return iv
}

// DeriveZ8AuthAppend derives the 8-byte outer SHA-1 authentication suffix on
// demand from the caller's own official Z 8 firmware package by locating the
// seed 24 bytes before the little-endian FIPS 180-4 SHA-1 IV literal inside
// the decrypted body and searching (m in {0x260, 0xD3}, a in 0..255, b in 0..255)
// against the pre-fed SHA1(body) state matching raw[:20].
func DeriveZ8AuthAppend(raw, body []byte) ([8]byte, error) {
	var zero [8]byte
	if len(raw) < headerSize {
		return zero, fmt.Errorf("%w: input shorter than 32-byte header", ErrAuthFailed)
	}
	needle := sha1IVNeedleLE()
	var seeds [][8]byte
	for pos := 0; pos+len(needle) <= len(body); {
		rel := bytes.Index(body[pos:], needle[:])
		if rel < 0 {
			break
		}
		at := pos + rel
		if at >= z8AuthSeedBack+8 {
			var s [8]byte
			copy(s[:], body[at-z8AuthSeedBack:at-z8AuthSeedBack+8])
			seeds = append(seeds, s)
		}
		pos = at + 1
	}
	if len(seeds) == 0 {
		return zero, fmt.Errorf("%w: no SHA-1 IV seed candidate found in decrypted body", ErrAuthFailed)
	}

	base := sha1.New()
	_, _ = base.Write(body)
	marshaler, ok := base.(encoding.BinaryMarshaler)
	if !ok {
		return zero, fmt.Errorf("%w: SHA-1 hash state does not support BinaryMarshaler", ErrAuthFailed)
	}
	stateBytes, err := marshaler.MarshalBinary()
	if err != nil {
		return zero, fmt.Errorf("%w: marshal SHA-1 state: %v", ErrAuthFailed, err)
	}

	probe := sha1.New()
	unmarshaler, ok := probe.(encoding.BinaryUnmarshaler)
	if !ok {
		return zero, fmt.Errorf("%w: SHA-1 hash state does not support BinaryUnmarshaler", ErrAuthFailed)
	}

	want := raw[:sha1.Size]
	models := [2]uint32{0x260, 0xD3}
	var cand [8]byte
	var sum [sha1.Size]byte
	var found [][8]byte

	for _, seed := range seeds {
		for _, m := range models {
			for a := uint32(0); a < 256; a++ {
				var term [8]byte
				for i := uint32(0); i < 8; i++ {
					term[i] = byte(a * ((i+1)*m + i*(i+1)/2))
				}
				for b := uint32(0); b < 256; b++ {
					bb := byte(b)
					cand[0] = seed[0] ^ (bb + term[0])
					cand[1] = seed[1] ^ (bb + term[1])
					cand[2] = seed[2] ^ (bb + term[2])
					cand[3] = seed[3] ^ (bb + term[3])
					cand[4] = seed[4] ^ (bb + term[4])
					cand[5] = seed[5] ^ (bb + term[5])
					cand[6] = seed[6] ^ (bb + term[6])
					cand[7] = seed[7] ^ (bb + term[7])

					if err := unmarshaler.UnmarshalBinary(stateBytes); err != nil {
						return zero, fmt.Errorf("%w: unmarshal SHA-1 state: %v", ErrAuthFailed, err)
					}
					_, _ = probe.Write(cand[:])
					if bytes.Equal(probe.Sum(sum[:0]), want) {
						dup := false
						for _, prev := range found {
							if prev == cand {
								dup = true
								break
							}
						}
						if !dup {
							found = append(found, cand)
						}
					}
				}
			}
		}
	}

	if len(found) == 0 {
		return zero, fmt.Errorf("%w: no candidate satisfies outer SHA-1(body || K8)", ErrAuthFailed)
	}
	if len(found) > 1 {
		return zero, fmt.Errorf("%w: ambiguous derivation (%d candidates matched)", ErrAuthFailed, len(found))
	}
	return found[0], nil
}

// ResolveZ8AuthAppend resolves and verifies the 8-byte outer SHA-1 suffix
// according to lookup priority:
//  1. explicit AuthHex / AuthConfig
//  2. env NKNOPEN_Z8_AUTH_APPEND / NKNOPEN_Z8_AUTH_CONFIG
//  3. local cache (~/.config/nknopen/z8_auth.json, macOS Application Support)
//  4. on-demand BYOK derivation from the caller's own input package
//
// The resolved key is always verified against raw[:20] == SHA1(body || K8),
// and is never printed or logged.
func ResolveZ8AuthAppend(raw, body []byte, opts AuthOptions) ([8]byte, string, string, error) {
	var zero [8]byte
	if strings.TrimSpace(opts.AuthHex) != "" && strings.TrimSpace(opts.AuthConfig) != "" {
		return zero, "", "", fmt.Errorf("%w: --auth-hex and --auth-config are mutually exclusive", ErrAuthFailed)
	}
	verify := func(k [8]byte) bool {
		sum := ComputeOuterSHA1(body, k)
		return bytes.Equal(sum[:], raw[:sha1.Size])
	}

	var k8 [8]byte
	var src string
	var savedTo string
	resolved := false

	if strings.TrimSpace(opts.AuthHex) != "" {
		k, err := ParseAuthAppendHex(opts.AuthHex)
		if err != nil {
			return zero, "", "", err
		}
		if !verify(k) {
			return zero, "", "", fmt.Errorf("%w: explicit --auth-hex does not match package outer SHA-1", ErrAuthFailed)
		}
		k8, src, resolved = k, "flag:--auth-hex", true
	} else if strings.TrimSpace(opts.AuthConfig) != "" {
		k, err := LoadAuthAppendFile(opts.AuthConfig)
		if err != nil {
			return zero, "", "", err
		}
		if !verify(k) {
			return zero, "", "", fmt.Errorf("%w: auth config %s does not match package outer SHA-1", ErrAuthFailed, opts.AuthConfig)
		}
		k8, src, resolved = k, "flag:--auth-config:"+opts.AuthConfig, true
	} else if envHex := strings.TrimSpace(os.Getenv(EnvZ8AuthAppend)); envHex != "" {
		k, err := ParseAuthAppendHex(envHex)
		if err != nil {
			return zero, "", "", err
		}
		if !verify(k) {
			return zero, "", "", fmt.Errorf("%w: env %s does not match package outer SHA-1", ErrAuthFailed, EnvZ8AuthAppend)
		}
		k8, src, resolved = k, "env:"+EnvZ8AuthAppend, true
	} else if envCfg := strings.TrimSpace(os.Getenv(EnvZ8AuthConfig)); envCfg != "" {
		k, err := LoadAuthAppendFile(envCfg)
		if err != nil {
			return zero, "", "", err
		}
		if !verify(k) {
			return zero, "", "", fmt.Errorf("%w: env %s (%s) does not match package outer SHA-1", ErrAuthFailed, EnvZ8AuthConfig, envCfg)
		}
		k8, src, resolved = k, "env:"+EnvZ8AuthConfig+":"+envCfg, true
	} else {
		// Tier 3: Local user cache (~/.config/nknopen/z8_auth.json).
		var cands []string
		if strings.TrimSpace(opts.CachePath) != "" {
			cands = []string{opts.CachePath}
		} else {
			cands = CandidateZ8AuthCachePaths()
		}
		for _, p := range cands {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				if k, lerr := LoadAuthAppendFile(p); lerr == nil && verify(k) {
					k8, src, resolved = k, "cache:"+p, true
					break
				}
			}
		}
		// Tier 4: Default HTTPS fetch from A2Sumie/NijiN.nknvolatile (verified against outer SHA-1 + 0600 auto-cache).
		if !resolved && !opts.Volatile.EffectiveOffline() {
			if k, vsrc, verr := FetchVolatileZ8Auth(opts.Volatile); verr == nil && verify(k) {
				k8, src, resolved = k, vsrc, true
				cachePath := strings.TrimSpace(opts.CachePath)
				if cachePath == "" {
					if p, cerr := DefaultZ8AuthCachePath(); cerr == nil {
						cachePath = p
					}
				}
				if cachePath != "" {
					if serr := SaveAuthAppendFile(cachePath, k8, "fetched and verified against outer SHA-1 from "+vsrc); serr == nil {
						savedTo = cachePath
					}
				}
			}
		}
	}

	// Tier 5: Local BYOK derivation directly from caller's own official Z_8_0312.bin.
	if !resolved {
		k, err := DeriveZ8AuthAppend(raw, body)
		if err != nil {
			return zero, "", "", err
		}
		k8, src = k, "derived:byok-in-memory"
	}

	if opts.SaveAuth && savedTo == "" {
		savePath := strings.TrimSpace(opts.CachePath)
		if savePath == "" {
			p, err := DefaultZ8AuthCachePath()
			if err != nil {
				return zero, "", "", err
			}
			savePath = p
		}
		if err := SaveAuthAppendFile(savePath, k8, "derived and verified locally from operator-supplied Z 8 firmware package"); err != nil {
			return zero, "", "", fmt.Errorf("save auth cache %s: %w", savePath, err)
		}
		savedTo = savePath
	}

	return k8, src, savedTo, nil
}

// ValidateZ8Version validates an "NN.NN" firmware version and enforces >= 03.12.
func ValidateZ8Version(ver string) error {
	if len(ver) != 5 || ver[2] != '.' ||
		!isASCIIDigit(ver[0]) || !isASCIIDigit(ver[1]) ||
		!isASCIIDigit(ver[3]) || !isASCIIDigit(ver[4]) {
		return fmt.Errorf("%w: invalid version %q (expected NN.NN, e.g. 03.13)", ErrPatchRejected, ver)
	}
	maj, _ := strconv.Atoi(ver[0:2])
	min, _ := strconv.Atoi(ver[3:5])
	if maj < 3 || (maj == 3 && min < 12) {
		return fmt.Errorf("%w: version %q must be >= 03.12", ErrPatchRejected, ver)
	}
	return nil
}

// ValidateZ8Tag validates a custom build tag strictly matching <a-z><0-9> (e.g. m0, s0).
func ValidateZ8Tag(tag string) error {
	if len(tag) != 2 || tag[0] < 'a' || tag[0] > 'z' || !isASCIIDigit(tag[1]) {
		return fmt.Errorf("%w: invalid tag %q (expected <a-z><0-9>, e.g. m0 or s0)", ErrPatchRejected, tag)
	}
	return nil
}

func isValidInputTag(tag string) bool {
	if len(tag) != 2 {
		return false
	}
	if tag[0] >= 'a' && tag[0] <= 'z' && isASCIIDigit(tag[1]) {
		return true
	}
	return isASCIIDigit(tag[0]) && isASCIIDigit(tag[1])
}

func isValidInputIdentity(ident string) bool {
	if len(ident) != 8 || ident[2] != '.' || ident[5] != '.' {
		return false
	}
	return isASCIIDigit(ident[0]) && isASCIIDigit(ident[1]) &&
		isASCIIDigit(ident[3]) && isASCIIDigit(ident[4]) &&
		isValidInputTag(ident[6:8])
}

func isValidEGModuleName(name string) bool {
	if len(name) != 16 || !strings.HasPrefix(name, "eg2070_") || !strings.HasSuffix(name, ".bi") {
		return false
	}
	for i := 7; i < 11; i++ {
		if !isASCIIDigit(name[i]) {
			return false
		}
	}
	return isValidInputTag(name[11:13])
}

// FormatEGModuleName formats the 16-byte directory module name "eg2070_NNNNtt.bi".
func FormatEGModuleName(ver, tag string) string {
	return "eg2070_" + ver[0:2] + ver[3:5] + tag + ".bi"
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// EncodePublicVersionWords encodes the 5-char version ("NN.NN") into the
// 12-byte AArch64 MOVZ w8 / MOVK w8, lsl #16 / MOVZ w9 triplet at EG +0xEB2A64.
func EncodePublicVersionWords(ver string) ([12]byte, error) {
	var out [12]byte
	if len(ver) != 5 || ver[2] != '.' ||
		!isASCIIDigit(ver[0]) || !isASCIIDigit(ver[1]) ||
		!isASCIIDigit(ver[3]) || !isASCIIDigit(ver[4]) {
		return out, fmt.Errorf("%w: invalid public version %q (expected NN.NN)", ErrPatchRejected, ver)
	}
	w0 := uint32(0x52800008) | (uint32(binary.LittleEndian.Uint16([]byte(ver[0:2]))) << 5)
	w1 := uint32(0x72A00008) | (uint32(binary.LittleEndian.Uint16([]byte(ver[2:4]))) << 5)
	w2 := uint32(0x52800009) | (uint32(ver[4]) << 5)
	binary.LittleEndian.PutUint32(out[0:4], w0)
	binary.LittleEndian.PutUint32(out[4:8], w1)
	binary.LittleEndian.PutUint32(out[8:12], w2)
	return out, nil
}

// DecodePublicVersionWords decodes the 12-byte AArch64 public version triplet
// and verifies its opcodes and trailing NUL byte.
func DecodePublicVersionWords(b []byte) (string, error) {
	if len(b) < 12 {
		return "", fmt.Errorf("%w: public version slice too short (%d bytes)", ErrPatchRejected, len(b))
	}
	w0 := binary.LittleEndian.Uint32(b[0:4])
	w1 := binary.LittleEndian.Uint32(b[4:8])
	w2 := binary.LittleEndian.Uint32(b[8:12])
	const immMask = uint32(0x1FFFE0)
	if (w0&^immMask) != 0x52800008 || (w1&^immMask) != 0x72A00008 || (w2&^immMask) != 0x52800009 {
		return "", fmt.Errorf("%w: unexpected instruction triplet at public version site (0x%08x 0x%08x 0x%08x)", ErrPatchRejected, w0, w1, w2)
	}
	imm0 := uint16((w0 >> 5) & 0xFFFF)
	imm1 := uint16((w1 >> 5) & 0xFFFF)
	imm2 := uint16((w2 >> 5) & 0xFFFF)
	if (imm2 >> 8) != 0 {
		return "", fmt.Errorf("%w: public version instruction missing NUL terminator", ErrPatchRejected)
	}
	var raw [5]byte
	binary.LittleEndian.PutUint16(raw[0:2], imm0)
	binary.LittleEndian.PutUint16(raw[2:4], imm1)
	raw[4] = byte(imm2 & 0xFF)
	return string(raw[:]), nil
}

// ComputeCanonicalEGSHA256 computes the SHA-256 of eg with ONLY the 6 allowed
// surgical windows zeroed (Cave #0, hook word, public version triplet, runtime
// identity, trailer identity, and trailing 2-byte EG CRC-16). Any byte changed
// anywhere else in EG (including Cave #0 overflow past +0x1000 or third-party
// patches) changes this digest.
func ComputeCanonicalEGSHA256(layout Z8PackageLayout, eg []byte) (string, error) {
	egLen := len(eg)
	windows := [6]struct {
		off int
		ln  int
	}{
		{layout.Cave0Off, layout.Cave0Limit},
		{layout.HookOff, 4},
		{layout.PubVerOff, 12},
		{layout.RuntimeIDOff, 8},
		{egLen - Z8V312TrailerBackOff, 8},
		{egLen - 2, 2},
	}
	h := sha256.New()
	zeros := make([]byte, layout.Cave0Limit)
	pos := 0
	for _, w := range windows {
		if w.off < pos || w.off+w.ln > egLen {
			return "", fmt.Errorf("%w: invalid EG window [0x%x..+0x%x] for EG length %d", ErrPatchRejected, w.off, w.ln, egLen)
		}
		_, _ = h.Write(eg[pos:w.off])
		for rem := w.ln; rem > 0; {
			chunk := rem
			if chunk > len(zeros) {
				chunk = len(zeros)
			}
			_, _ = h.Write(zeros[:chunk])
			rem -= chunk
		}
		pos = w.off + w.ln
	}
	_, _ = h.Write(eg[pos:])
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validateOuterHeader(layout Z8PackageLayout, raw []byte) error {
	if len(raw) != layout.PackageBytes {
		return fmt.Errorf("%w: unsupported package length %d (expected Z 8 v3.12 %d bytes)", ErrPatchRejected, len(raw), layout.PackageBytes)
	}
	if !IsLegacyNikonPackage(raw) {
		return fmt.Errorf("%w: input is not a legacy Nikon firmware package", ErrNotLegacyPackage)
	}
	if layout.OuterContextHex != "" {
		gotCtx := hex.EncodeToString(raw[sha1.Size:headerSize])
		if !strings.EqualFold(gotCtx, layout.OuterContextHex) {
			return fmt.Errorf("%w: outer header context raw[20:32] whitelist mismatch (got %s, want official Z 8 v3.12 %s)",
				ErrPatchRejected, gotCtx, layout.OuterContextHex)
		}
	}
	return nil
}

func validateContainerLayout(layout Z8PackageLayout, raw []byte, mods []ModuleEntry) error {
	if err := validateOuterHeader(layout, raw); err != nil {
		return err
	}
	if len(mods) != len(layout.Modules) {
		return fmt.Errorf("%w: module count %d != expected %d", ErrPatchRejected, len(mods), len(layout.Modules))
	}
	for i, spec := range layout.Modules {
		m := mods[i]
		if m.Offset != spec.Offset || m.Length != spec.Length {
			return fmt.Errorf("%w: module[%d] (%s) layout (off=%d len=%d) != expected (off=%d len=%d)",
				ErrPatchRejected, i, m.Name, m.Offset, m.Length, spec.Offset, spec.Length)
		}
		if i == layout.EGIndex {
			if !isValidEGModuleName(m.Name) {
				return fmt.Errorf("%w: unsupported EG module name %q", ErrPatchRejected, m.Name)
			}
		} else {
			if m.Name != spec.Name {
				return fmt.Errorf("%w: module[%d] name %q != expected %q (wrong camera or firmware base)", ErrPatchRejected, i, m.Name, spec.Name)
			}
			if spec.SHA256 != "" {
				sum := sha256.Sum256(m.Data)
				gotSHA := hex.EncodeToString(sum[:])
				if !strings.EqualFold(gotSHA, spec.SHA256) {
					return fmt.Errorf("%w: untouched module[%d] (%s) SHA-256 whitelist mismatch (got %s, want %s)",
						ErrPatchRejected, i, m.Name, gotSHA, spec.SHA256)
				}
			}
		}
	}
	return nil
}

func inspectEG(layout Z8PackageLayout, egMod ModuleEntry, stub []byte) (Z8EGInspection, error) {
	eg := egMod.Data
	if len(eg) < layout.RuntimeIDOff+8 || len(eg) < layout.PubVerOff+12 || len(eg) < layout.HookOff+4 || len(eg) < layout.Cave0Off+layout.Cave0Limit || len(eg) < Z8V312TrailerBackOff {
		return Z8EGInspection{}, fmt.Errorf("%w: EG image too small (%d bytes)", ErrPatchRejected, len(eg))
	}
	if len(stub) > 0 {
		if len(stub) > layout.Cave0Limit {
			return Z8EGInspection{}, fmt.Errorf("%w: stub length %d exceeds Cave #0 limit %d", ErrPatchRejected, len(stub), layout.Cave0Limit)
		}
		if len(stub)&3 != 0 {
			return Z8EGInspection{}, fmt.Errorf("%w: stub length %d is not 4-byte aligned", ErrPatchRejected, len(stub))
		}
	}

	canonSHA, err := ComputeCanonicalEGSHA256(layout, eg)
	if err != nil {
		return Z8EGInspection{}, err
	}
	if layout.CanonicalEGSHA256 != "" && !strings.EqualFold(canonSHA, layout.CanonicalEGSHA256) {
		return Z8EGInspection{}, fmt.Errorf(
			"%w: canonical normalized EG SHA-256 whitelist mismatch (got %s, want official Z 8 v3.12 %s): EG contains unauthorized modifications outside the 6 allowed Cave #0 / hook / version / CRC windows (third-party patched, Cave #0 overflow, or wrong firmware base is rejected)",
			ErrPatchRejected, canonSHA, layout.CanonicalEGSHA256,
		)
	}

	rtIdent := string(eg[layout.RuntimeIDOff : layout.RuntimeIDOff+8])
	if !isValidInputIdentity(rtIdent) {
		return Z8EGInspection{}, fmt.Errorf("%w: invalid EG runtime identity %q at 0x%x", ErrPatchRejected, rtIdent, layout.RuntimeIDOff)
	}
	trIdent := string(eg[len(eg)-Z8V312TrailerBackOff : len(eg)-3])
	if trIdent != rtIdent {
		return Z8EGInspection{}, fmt.Errorf("%w: EG runtime identity %q != trailer identity %q", ErrPatchRejected, rtIdent, trIdent)
	}
	pubVer, err := DecodePublicVersionWords(eg[layout.PubVerOff : layout.PubVerOff+12])
	if err != nil {
		return Z8EGInspection{}, err
	}
	if pubVer != rtIdent[:5] {
		return Z8EGInspection{}, fmt.Errorf("%w: EG public version %q != runtime identity version %q", ErrPatchRejected, pubVer, rtIdent[:5])
	}
	wantModName := FormatEGModuleName(rtIdent[:5], rtIdent[6:8])
	if egMod.Name != wantModName {
		return Z8EGInspection{}, fmt.Errorf("%w: directory EG name %q != expected %q for identity %q", ErrPatchRejected, egMod.Name, wantModName, rtIdent)
	}

	hookWord := binary.LittleEndian.Uint32(eg[layout.HookOff : layout.HookOff+4])
	cave := eg[layout.Cave0Off : layout.Cave0Off+layout.Cave0Limit]
	nonZero := 0
	for _, b := range cave {
		if b != 0 {
			nonZero++
		}
	}

	var state string
	switch hookWord {
	case Z8V312HookStockOp:
		if nonZero != 0 {
			return Z8EGInspection{}, fmt.Errorf("%w: stock hook 0x%08x present, but Cave #0 has %d non-zero bytes", ErrPatchRejected, hookWord, nonZero)
		}
		state = "stock-ready"
	case Z8V312HookPatchOp:
		if len(stub) > 0 {
			padded := make([]byte, layout.Cave0Limit)
			copy(padded, stub)
			if bytes.Equal(cave, padded) {
				state = "already-patched"
			} else {
				state = "patched-different-stub"
			}
		} else {
			state = "patched"
		}
	default:
		return Z8EGInspection{}, fmt.Errorf("%w: unexpected opcode at hook offset 0x%x: got 0x%08x (expected stock 0x%08x or patched 0x%08x)",
			ErrPatchRejected, layout.HookOff, hookWord, uint32(Z8V312HookStockOp), uint32(Z8V312HookPatchOp))
	}

	return Z8EGInspection{
		ModuleName:        egMod.Name,
		EGLength:          len(eg),
		RuntimeIdentity:   rtIdent,
		TrailerIdentity:   trIdent,
		PublicVersion:     pubVer,
		HookWord:          hookWord,
		HookWordHex:       fmt.Sprintf("0x%08x", hookWord),
		Cave0NonZero:      nonZero,
		CanonicalEGSHA256: canonSHA,
		State:             state,
	}, nil
}

// CheckZ8V312 decrypts and validates a Nikon Z 8 v3.12 .bin package without
// modifying anything.
func CheckZ8V312(raw, stub []byte, firmwarePath, explicitKeyPath string, authOpts AuthOptions) (*Z8CheckReport, error) {
	return checkZ8WithLayout(DefaultZ8V312Layout(), raw, stub, firmwarePath, explicitKeyPath, authOpts)
}

func checkZ8WithLayout(layout Z8PackageLayout, raw, stub []byte, firmwarePath, explicitKeyPath string, authOpts AuthOptions) (*Z8CheckReport, error) {
	if err := validateOuterHeader(layout, raw); err != nil {
		return nil, err
	}
	key, plain, mods, err := ResolveZ8TablesAndDecryptWithOptions(raw, firmwarePath, explicitKeyPath, authOpts.Volatile)
	if err != nil {
		return nil, err
	}
	if err := validateContainerLayout(layout, raw, mods); err != nil {
		return nil, err
	}
	body := plain[headerSize:]
	_, authSrc, savedTo, err := ResolveZ8AuthAppend(raw, body, authOpts)
	if err != nil {
		return nil, err
	}
	egInfo, err := inspectEG(layout, mods[layout.EGIndex], stub)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(mods))
	for i, m := range mods {
		names[i] = m.Name
	}
	return &Z8CheckReport{
		PackageBytes: len(raw),
		KeySource:    key.Source,
		AuthSource:   authSrc,
		AuthSavedTo:  savedTo,
		OuterSHA1OK:  true,
		BodyCRC16OK:  true,
		WhitelistOK:  true,
		ModuleCount:  len(mods),
		Modules:      names,
		EG:           egInfo,
	}, nil
}

// PatchOrRevertZ8V312 applies surgical Cave #0 ml_stub patching (or stock
// reversion when opts.Revert is set) to a Nikon Z 8 v3.12 .bin package and
// performs full round-trip decryption, checksum/SHA-1, untouched-module, and
// exact EG diff-accounting verification before returning the output bytes.
func PatchOrRevertZ8V312(raw []byte, opts Z8PatchOptions) ([]byte, *Z8PatchReport, error) {
	return patchOrRevertZ8WithLayout(DefaultZ8V312Layout(), raw, opts)
}

func patchOrRevertZ8WithLayout(layout Z8PackageLayout, raw []byte, opts Z8PatchOptions) ([]byte, *Z8PatchReport, error) {
	if opts.KeepVersion && strings.TrimSpace(opts.Version) != "" {
		return nil, nil, fmt.Errorf("%w: --version and --keep-version are mutually exclusive", ErrPatchRejected)
	}
	if opts.Revert && len(opts.Stub) > 0 {
		return nil, nil, fmt.Errorf("%w: --stub cannot be used with --revert", ErrPatchRejected)
	}
	if !opts.Revert && len(opts.Stub) == 0 {
		return nil, nil, fmt.Errorf("%w: --stub is required in patch mode", ErrPatchRejected)
	}
	if err := validateOuterHeader(layout, raw); err != nil {
		return nil, nil, err
	}

	key, plain, mods, err := ResolveZ8TablesAndDecryptWithOptions(raw, opts.FirmwarePath, opts.KeyPath, opts.Auth.Volatile)
	if err != nil {
		return nil, nil, err
	}
	if err := validateContainerLayout(layout, raw, mods); err != nil {
		return nil, nil, err
	}
	inBody := plain[headerSize:]
	k8, authSrc, savedTo, err := ResolveZ8AuthAppend(raw, inBody, opts.Auth)
	if err != nil {
		return nil, nil, err
	}

	egMod := mods[layout.EGIndex]
	inEGInfo, err := inspectEG(layout, egMod, opts.Stub)
	if err != nil {
		return nil, nil, err
	}
	inVer := inEGInfo.RuntimeIdentity[:5]
	inTag := inEGInfo.RuntimeIdentity[6:8]

	var mode string
	var outVer, outTag string
	verArg := strings.TrimSpace(opts.Version)
	tagArg := strings.TrimSpace(opts.Tag)

	if opts.Revert {
		mode = "revert"
		switch {
		case opts.KeepVersion:
			if err := ValidateZ8Version(inVer); err != nil {
				return nil, nil, err
			}
			outVer = inVer
			if tagArg != "" {
				if err := ValidateZ8Tag(tagArg); err != nil {
					return nil, nil, err
				}
				outTag = tagArg
			} else {
				outTag = inTag
			}
		case verArg != "":
			if err := ValidateZ8Version(verArg); err != nil {
				return nil, nil, err
			}
			outVer = verArg
			if tagArg != "" {
				if err := ValidateZ8Tag(tagArg); err != nil {
					return nil, nil, err
				}
				outTag = tagArg
			} else {
				outTag = "s0"
			}
		default:
			outVer = "03.12"
			if tagArg != "" {
				if err := ValidateZ8Tag(tagArg); err != nil {
					return nil, nil, err
				}
				outTag = tagArg
			} else {
				outTag = "00"
			}
		}
	} else {
		switch inEGInfo.State {
		case "stock-ready":
			mode = "patch"
		case "patched-different-stub", "already-patched":
			if !opts.Upgrade {
				return nil, nil, fmt.Errorf("%w: input EG is already hooked (%s); pass --upgrade to replace the Cave #0 stub", ErrPatchRejected, inEGInfo.State)
			}
			mode = "upgrade"
		default:
			return nil, nil, fmt.Errorf("%w: unsupported EG state %q", ErrPatchRejected, inEGInfo.State)
		}

		switch {
		case opts.KeepVersion:
			if err := ValidateZ8Version(inVer); err != nil {
				return nil, nil, err
			}
			outVer = inVer
			if tagArg != "" {
				if err := ValidateZ8Tag(tagArg); err != nil {
					return nil, nil, err
				}
				outTag = tagArg
			} else {
				outTag = inTag
			}
		case verArg != "":
			if err := ValidateZ8Version(verArg); err != nil {
				return nil, nil, err
			}
			outVer = verArg
			if tagArg != "" {
				if err := ValidateZ8Tag(tagArg); err != nil {
					return nil, nil, err
				}
				outTag = tagArg
			} else {
				outTag = "m0"
			}
		default:
			return nil, nil, fmt.Errorf("%w: specify --version NN.NN (e.g. 03.13) or --keep-version", ErrPatchRejected)
		}
	}

	pubWords, err := EncodePublicVersionWords(outVer)
	if err != nil {
		return nil, nil, err
	}
	outIdent := outVer + "." + outTag
	outModName := FormatEGModuleName(outVer, outTag)

	// Construct patched body on a clean copy.
	outBody := make([]byte, len(inBody))
	copy(outBody, inBody)

	// Update EG module directory entry name (16 bytes NUL-padded).
	egDirNameOff := dirOffsetInBody + 16 + layout.EGIndex*32
	for i := 0; i < 16; i++ {
		outBody[egDirNameOff+i] = 0
	}
	copy(outBody[egDirNameOff:egDirNameOff+16], outModName)

	// Patch EG in place inside outBody.
	egStart := int(egMod.Offset)
	egEnd := egStart + int(egMod.Length)
	outEG := outBody[egStart:egEnd]

	// 1. Cave #0 + Hook word.
	clear(outEG[layout.Cave0Off : layout.Cave0Off+layout.Cave0Limit])
	if opts.Revert {
		binary.LittleEndian.PutUint32(outEG[layout.HookOff:layout.HookOff+4], Z8V312HookStockOp)
	} else {
		copy(outEG[layout.Cave0Off:layout.Cave0Off+layout.Cave0Limit], opts.Stub)
		binary.LittleEndian.PutUint32(outEG[layout.HookOff:layout.HookOff+4], Z8V312HookPatchOp)
	}

	// 2. Three EG version fields.
	copy(outEG[layout.PubVerOff:layout.PubVerOff+12], pubWords[:])
	copy(outEG[layout.RuntimeIDOff:layout.RuntimeIDOff+8], outIdent)
	copy(outEG[len(outEG)-Z8V312TrailerBackOff:len(outEG)-3], outIdent)

	// 3. Recompute EG CRC-16-XMODEM.
	egCRC := crc16XMODEMFast(outEG[:len(outEG)-2])
	binary.BigEndian.PutUint16(outEG[len(outEG)-2:], egCRC)

	// 4. Recompute outer body CRC-16-XMODEM and keep 14 trailing padding bytes zero.
	bodyCRC := crc16XMODEMFast(outBody[:len(outBody)-trailerSize])
	binary.BigEndian.PutUint16(outBody[len(outBody)-trailerSize:len(outBody)-trailerSize+2], bodyCRC)
	clear(outBody[len(outBody)-trailerSize+2:])

	// 5. Assemble plaintext container: SHA1(body || K8) || raw[20:32] || outBody.
	outPlain := make([]byte, len(raw))
	outerDigest := ComputeOuterSHA1(outBody, k8)
	copy(outPlain[0:sha1.Size], outerDigest[:])
	copy(outPlain[sha1.Size:headerSize], raw[sha1.Size:headerSize])
	copy(outPlain[headerSize:], outBody)

	// 6. Re-XOR body[32:] using identical keystream.
	outRaw, err := EncryptLegacy(outPlain, key)
	if err != nil {
		return nil, nil, err
	}

	// 7. Mandatory full round-trip decryption & diff-accounting verification.
	var expectStub []byte
	if !opts.Revert {
		expectStub = opts.Stub
	}
	verifyRep, err := verifyZ8WithResolved(layout, outRaw, raw, inBody, mods, inEGInfo, expectStub, opts.KeyPath, opts.Auth.Volatile, &k8, authSrc, savedTo)
	if err != nil {
		return nil, nil, fmt.Errorf("post-patch round-trip verification failed: %w", err)
	}
	if opts.Revert && verifyRep.EG.HookWord != Z8V312HookStockOp {
		return nil, nil, fmt.Errorf("%w: post-revert hook mismatch (got %s)", ErrPatchRejected, verifyRep.EG.HookWordHex)
	}
	if !opts.Revert && verifyRep.EG.State != "already-patched" {
		return nil, nil, fmt.Errorf("%w: post-patch EG state %q != already-patched", ErrPatchRejected, verifyRep.EG.State)
	}
	if verifyRep.EG.RuntimeIdentity != outIdent || verifyRep.EG.ModuleName != outModName {
		return nil, nil, fmt.Errorf("%w: post-patch identity mismatch (%s / %s)", ErrPatchRejected, verifyRep.EG.RuntimeIdentity, verifyRep.EG.ModuleName)
	}

	rep := &Z8PatchReport{
		Mode:             mode,
		InputIdentity:    inEGInfo.RuntimeIdentity,
		OutputIdentity:   outIdent,
		InputModuleName:  inEGInfo.ModuleName,
		OutputModuleName: outModName,
		StubLength:       len(opts.Stub),
		KeySource:        key.Source,
		AuthSource:       authSrc,
		AuthSavedTo:      savedTo,
		EGCRC16Hex:       fmt.Sprintf("0x%04x", egCRC),
		BodyCRC16Hex:     fmt.Sprintf("0x%04x", bodyCRC),
		Verify:           *verifyRep,
	}
	return outRaw, rep, nil
}

// VerifyZ8V312 independently decrypts and verifies patchedRaw. When baselineRaw
// is non-nil, it also proves byte-for-byte identity of raw[20:32], all 4
// untouched modules, and exact EG diff accounting (zero bytes changed outside
// Cave #0, hook word, 3 version fields, and trailing 2-byte CRC-16).
func VerifyZ8V312(patchedRaw, baselineRaw, stub []byte, patchedPath, explicitKeyPath string, authOpts AuthOptions) (*Z8VerifyReport, error) {
	return verifyZ8WithLayout(DefaultZ8V312Layout(), patchedRaw, baselineRaw, stub, patchedPath, explicitKeyPath, authOpts)
}

func verifyZ8WithLayout(layout Z8PackageLayout, patchedRaw, baselineRaw, stub []byte, patchedPath, explicitKeyPath string, authOpts AuthOptions) (*Z8VerifyReport, error) {
	if err := validateOuterHeader(layout, patchedRaw); err != nil {
		return nil, err
	}
	if len(baselineRaw) > 0 {
		if err := validateOuterHeader(layout, baselineRaw); err != nil {
			return nil, fmt.Errorf("baseline layout: %w", err)
		}
		_, basePlain, baseMods, err := ResolveZ8TablesAndDecryptWithOptions(baselineRaw, "", explicitKeyPath, authOpts.Volatile)
		if err != nil {
			return nil, fmt.Errorf("baseline decrypt/validate: %w", err)
		}
		if err := validateContainerLayout(layout, baselineRaw, baseMods); err != nil {
			return nil, fmt.Errorf("baseline layout: %w", err)
		}
		baseBody := basePlain[headerSize:]
		k8, authSrc, savedTo, err := ResolveZ8AuthAppend(baselineRaw, baseBody, authOpts)
		if err != nil {
			return nil, fmt.Errorf("baseline auth: %w", err)
		}
		baseEGInfo, err := inspectEG(layout, baseMods[layout.EGIndex], nil)
		if err != nil {
			return nil, fmt.Errorf("baseline EG inspect: %w", err)
		}
		return verifyZ8WithResolved(layout, patchedRaw, baselineRaw, baseBody, baseMods, baseEGInfo, stub, explicitKeyPath, authOpts.Volatile, &k8, authSrc, savedTo)
	}

	key, plain, mods, err := ResolveZ8TablesAndDecryptWithOptions(patchedRaw, patchedPath, explicitKeyPath, authOpts.Volatile)
	if err != nil {
		return nil, err
	}
	if err := validateContainerLayout(layout, patchedRaw, mods); err != nil {
		return nil, err
	}
	body := plain[headerSize:]
	_, authSrc, savedTo, err := ResolveZ8AuthAppend(patchedRaw, body, authOpts)
	if err != nil {
		return nil, err
	}
	egInfo, err := inspectEG(layout, mods[layout.EGIndex], stub)
	if err != nil {
		return nil, err
	}
	if len(stub) > 0 && egInfo.State != "already-patched" {
		return nil, fmt.Errorf("%w: verified image state is %q (does not match supplied --stub)", ErrPatchRejected, egInfo.State)
	}
	return &Z8VerifyReport{
		PackageBytes:    len(patchedRaw),
		KeySource:       key.Source,
		AuthSource:      authSrc,
		AuthSavedTo:     savedTo,
		OuterSHA1OK:     true,
		BodyCRC16OK:     true,
		AllModuleCRCsOK: true,
		WhitelistOK:     true,
		EG:              egInfo,
	}, nil
}

func verifyZ8WithResolved(layout Z8PackageLayout, patchedRaw, baselineRaw, baseBody []byte, baseMods []ModuleEntry, baseEGInfo Z8EGInspection, stub []byte, explicitKeyPath string, volOpts VolatileOptions, k8 *[8]byte, authSrc, savedTo string) (*Z8VerifyReport, error) {
	key, plain, mods, err := ResolveZ8TablesAndDecryptWithOptions(patchedRaw, "", explicitKeyPath, volOpts)
	if err != nil {
		return nil, err
	}
	if err := validateContainerLayout(layout, patchedRaw, mods); err != nil {
		return nil, err
	}
	body := plain[headerSize:]
	gotDigest := ComputeOuterSHA1(body, *k8)
	if !bytes.Equal(gotDigest[:], patchedRaw[:sha1.Size]) {
		return nil, fmt.Errorf("%w: patched package outer SHA-1 mismatch", ErrAuthFailed)
	}
	egInfo, err := inspectEG(layout, mods[layout.EGIndex], stub)
	if err != nil {
		return nil, err
	}
	if len(stub) > 0 && egInfo.State != "already-patched" {
		return nil, fmt.Errorf("%w: verified image state is %q (does not match supplied --stub)", ErrPatchRejected, egInfo.State)
	}

	// Verify raw[20:32] outer context preserved verbatim.
	if !bytes.Equal(patchedRaw[sha1.Size:headerSize], baselineRaw[sha1.Size:headerSize]) {
		return nil, fmt.Errorf("%w: outer header context raw[20:32] changed", ErrPatchRejected)
	}
	// Verify body[:32] spaces and directory header [32:48] preserved verbatim.
	if !bytes.Equal(body[:dirOffsetInBody+16], baseBody[:dirOffsetInBody+16]) {
		return nil, fmt.Errorf("%w: body space label or directory header changed", ErrPatchRejected)
	}
	// Verify every non-EG directory entry and non-EG module byte-for-byte identical.
	var untouched []string
	for i := range mods {
		entOff := dirOffsetInBody + 16 + i*32
		if i == layout.EGIndex {
			// Offset, length, and reserved bytes of EG dir entry must be identical.
			if !bytes.Equal(body[entOff+16:entOff+32], baseBody[entOff+16:entOff+32]) {
				return nil, fmt.Errorf("%w: EG directory metadata (offset/length/reserved) changed", ErrPatchRejected)
			}
			continue
		}
		if !bytes.Equal(body[entOff:entOff+32], baseBody[entOff:entOff+32]) {
			return nil, fmt.Errorf("%w: untouched module[%d] (%s) directory entry changed", ErrPatchRejected, i, mods[i].Name)
		}
		if !bytes.Equal(mods[i].Data, baseMods[i].Data) {
			return nil, fmt.Errorf("%w: untouched module[%d] (%s) payload bytes modified", ErrPatchRejected, i, mods[i].Name)
		}
		untouched = append(untouched, mods[i].Name)
	}

	// Exact diff accounting inside EG: strictly 0 bytes may differ outside these 6 windows.
	baseEG := baseMods[layout.EGIndex].Data
	outEG := mods[layout.EGIndex].Data
	windows := []Z8DiffWindow{
		{Name: "cave0_stub", Offset: layout.Cave0Off, Length: layout.Cave0Limit},
		{Name: "hook_word", Offset: layout.HookOff, Length: 4},
		{Name: "public_version_words", Offset: layout.PubVerOff, Length: 12},
		{Name: "runtime_identity", Offset: layout.RuntimeIDOff, Length: 8},
		{Name: "trailer_identity", Offset: len(outEG) - Z8V312TrailerBackOff, Length: 8},
		{Name: "eg_crc16", Offset: len(outEG) - 2, Length: 2},
	}

	pos := 0
	unexpected := 0
	firstUnexpected := -1
	for i := range windows {
		w := &windows[i]
		if pos > w.Offset {
			return nil, fmt.Errorf("%w: overlapping diff windows at 0x%x", ErrPatchRejected, w.Offset)
		}
		if !bytes.Equal(baseEG[pos:w.Offset], outEG[pos:w.Offset]) {
			for k := pos; k < w.Offset; k++ {
				if baseEG[k] != outEG[k] {
					if firstUnexpected < 0 {
						firstUnexpected = k
					}
					unexpected++
				}
			}
		}
		changed := 0
		for k := w.Offset; k < w.Offset+w.Length; k++ {
			if baseEG[k] != outEG[k] {
				changed++
			}
		}
		w.ChangedBytes = changed
		pos = w.Offset + w.Length
	}
	if pos < len(outEG) && !bytes.Equal(baseEG[pos:], outEG[pos:]) {
		for k := pos; k < len(outEG); k++ {
			if baseEG[k] != outEG[k] {
				if firstUnexpected < 0 {
					firstUnexpected = k
				}
				unexpected++
			}
		}
	}
	if unexpected > 0 {
		return nil, fmt.Errorf("%w: found %d unexpected byte difference(s) outside allowed EG windows (first at EG +0x%x)", ErrPatchRejected, unexpected, firstUnexpected)
	}

	return &Z8VerifyReport{
		PackageBytes:       len(patchedRaw),
		KeySource:          key.Source,
		AuthSource:         authSrc,
		AuthSavedTo:        savedTo,
		OuterSHA1OK:        true,
		BodyCRC16OK:        true,
		AllModuleCRCsOK:    true,
		WhitelistOK:        true,
		EG:                 egInfo,
		BaselineCompared:   true,
		OuterContextMatch:  true,
		UntouchedModulesOK: true,
		UntouchedModules:   untouched,
		EGWindows:          windows,
		UnexpectedEGDiffs:  0,
		BaselineIdentity:   baseEGInfo.RuntimeIdentity,
		BaselineModuleName: baseEGInfo.ModuleName,
	}, nil
}
