// SPDX-License-Identifier: Apache-2.0
// Clean-room remote volatile key/auth reader for legacy Nikon firmware packages.
//
// Zero XOR tables, zero auth_append constants, and zero Nikon firmware bytes
// are embedded in this repository. By default, when explicit flags, env vars,
// and local caches do not supply key.json / z8_auth.json, nknopen fetches and
// cryptographically verifies them from A2Sumie/NijiN.nknvolatile (or a custom
// --volatile-url / NKNOPEN_VOLATILE_URL) and caches verified copies locally
// with mode 0600, falling back to on-demand local BYOK recovery offline.
package fwunpack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultVolatileURL is the canonical remote raw base URL hosting key.json
	// and z8_auth.json outside the nknopen clean-room source repository.
	DefaultVolatileURL = "https://raw.githubusercontent.com/A2Sumie/NijiN.nknvolatile/main"

	// EnvVolatileURL overrides DefaultVolatileURL when --volatile-url is unset.
	EnvVolatileURL = "NKNOPEN_VOLATILE_URL"

	// EnvOffline disables all remote volatile HTTP/HTTPS fetches when truthy
	// ("1", "true", "yes", "on").
	EnvOffline = "NKNOPEN_OFFLINE"

	volatileDefaultTimeout  = 5 * time.Second
	volatileMaxKeyBytes     = 256 * 1024
	volatileMaxAuthBytes    = 16 * 1024
	volatileKeyFilename     = "key.json"
	volatileZ8AuthFilename  = "z8_auth.json"
)

// ErrVolatileFetch indicates a remote volatile key/auth fetch failed or did not
// pass integrity validation.
var ErrVolatileFetch = errors.New("fwunpack: remote volatile key fetch failed")

// VolatileOptions configures remote volatile key.json / z8_auth.json resolution
// and local caching.
type VolatileOptions struct {
	VolatileURL  string       // Explicit base URL override (--volatile-url)
	Offline      bool         // Disable network fetches (--offline)
	HTTPClient   *http.Client // Optional HTTP client (defaults to 5s timeout)
	KeyCachePath string       // Optional explicit key.json cache path override (used in tests)
}

// IsOfflineEnv reports whether NKNOPEN_OFFLINE is set to a truthy value.
func IsOfflineEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvOffline)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// EffectiveOffline reports whether remote volatile fetches are disabled via
// either opts.Offline or NKNOPEN_OFFLINE.
func (o VolatileOptions) EffectiveOffline() bool {
	return o.Offline || IsOfflineEnv()
}

// ResolveVolatileBaseURL resolves the effective volatile base URL according to
// precedence: explicit flag -> NKNOPEN_VOLATILE_URL -> DefaultVolatileURL.
func ResolveVolatileBaseURL(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return strings.TrimRight(s, "/")
	}
	if s := strings.TrimSpace(os.Getenv(EnvVolatileURL)); s != "" {
		return strings.TrimRight(s, "/")
	}
	return DefaultVolatileURL
}

// ValidateVolatileBaseURL ensures baseURL is a clean http:// or https:// URL.
func ValidateVolatileBaseURL(baseURL string) (string, error) {
	clean := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if clean == "" {
		return "", fmt.Errorf("%w: empty volatile base URL", ErrVolatileFetch)
	}
	u, err := url.Parse(clean)
	if err != nil {
		return "", fmt.Errorf("%w: invalid volatile URL %q: %v", ErrVolatileFetch, clean, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("%w: unsupported volatile URL scheme %q (want https or http)", ErrVolatileFetch, u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("%w: volatile URL %q missing host", ErrVolatileFetch, clean)
	}
	return clean, nil
}

func (o VolatileOptions) httpClient() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return &http.Client{Timeout: volatileDefaultTimeout}
}

func fetchVolatileBytes(opts VolatileOptions, filename string, maxBytes int64) ([]byte, string, error) {
	if opts.EffectiveOffline() {
		return nil, "", fmt.Errorf("%w: offline mode enabled", ErrVolatileFetch)
	}
	base, err := ValidateVolatileBaseURL(ResolveVolatileBaseURL(opts.VolatileURL))
	if err != nil {
		return nil, "", err
	}
	target := base + "/" + filename
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, target, fmt.Errorf("%w: build request %s: %v", ErrVolatileFetch, target, err)
	}
	req.Header.Set("User-Agent", "nknopen-fwunpack/1")
	req.Header.Set("Accept", "application/json")

	resp, err := opts.httpClient().Do(req)
	if err != nil {
		return nil, target, fmt.Errorf("%w: GET %s: %v", ErrVolatileFetch, target, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, target, fmt.Errorf("%w: GET %s returned HTTP %d", ErrVolatileFetch, target, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, target, fmt.Errorf("%w: read %s: %v", ErrVolatileFetch, target, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, target, fmt.Errorf("%w: response from %s exceeds %d byte limit", ErrVolatileFetch, target, maxBytes)
	}
	return raw, target, nil
}

// ParseKeyFileBytes parses and validates key.json bytes. When requireSelfCheck
// is true (mandatory for remote volatile fetches), SHA-256 self_check digests
// MUST be present and match T1, T2, and T3.
func ParseKeyFileBytes(raw []byte, source string, requireSelfCheck bool) (KeyTables, error) {
	var kf KeyFileJSON
	if err := json.Unmarshal(raw, &kf); err != nil {
		return KeyTables{}, fmt.Errorf("%w: parse JSON %s: %v", ErrBadKeyFile, source, err)
	}
	if requireSelfCheck && len(kf.SelfCheck) == 0 {
		return KeyTables{}, fmt.Errorf("%w: %s missing required self_check digests", ErrBadKeyFile, source)
	}

	decodeTable := func(name, hexStr string) ([256]byte, error) {
		var dst [256]byte
		clean := strings.TrimSpace(hexStr)
		if clean == "" {
			return dst, fmt.Errorf("%w: %s missing table %s", ErrBadKeyFile, source, name)
		}
		b, err := hex.DecodeString(clean)
		if err != nil {
			return dst, fmt.Errorf("%w: %s invalid hex for %s: %v", ErrBadKeyFile, source, name, err)
		}
		if len(b) != 256 {
			return dst, fmt.Errorf("%w: %s table %s length %d != 256", ErrBadKeyFile, source, name, len(b))
		}
		if requireSelfCheck || len(kf.SelfCheck) > 0 {
			want, ok := kf.SelfCheck[name]
			if !ok || strings.TrimSpace(want) == "" {
				return dst, fmt.Errorf("%w: %s missing self_check for %s", ErrBadKeyFile, source, name)
			}
			sum := sha256.Sum256(b)
			got := hex.EncodeToString(sum[:])
			if !strings.EqualFold(got, strings.TrimSpace(want)) {
				return dst, fmt.Errorf("%w: %s table %s self_check mismatch (got %s, want %s)", ErrBadKeyFile, source, name, got, want)
			}
		}
		copy(dst[:], b)
		return dst, nil
	}

	t1, err := decodeTable("T1", kf.T1)
	if err != nil {
		return KeyTables{}, err
	}
	t2, err := decodeTable("T2", kf.T2)
	if err != nil {
		return KeyTables{}, err
	}
	t3, err := decodeTable("T3", kf.T3)
	if err != nil {
		return KeyTables{}, err
	}

	return KeyTables{T1: t1, T2: t2, T3: t3, Source: source}, nil
}

// ParseAuthAppendJSONBytes parses {"auth_append":"<16-hex>"} without echoing
// secret bytes into any error message.
func ParseAuthAppendJSONBytes(raw []byte, source string) ([8]byte, error) {
	var zero [8]byte
	var cfg z8AuthConfigJSON
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return zero, fmt.Errorf("%w: parse auth config %s: %v", ErrAuthFailed, source, err)
	}
	if strings.TrimSpace(cfg.AuthAppend) == "" {
		return zero, fmt.Errorf("%w: auth config %s missing auth_append field", ErrAuthFailed, source)
	}
	return ParseAuthAppendHex(cfg.AuthAppend)
}

func saveKeyFileAtomic(path string, k KeyTables, sources []KeySourceEntry, generatedAt string) error {
	h1 := sha256.Sum256(k.T1[:])
	h2 := sha256.Sum256(k.T2[:])
	h3 := sha256.Sum256(k.T3[:])
	kf := KeyFileJSON{
		Scheme:      "plain[0x20 + i] = cipher[0x20 + i] ^ T1[i&0xFF] ^ T2[(i>>8)&0xFF] ^ T3[(i>>16)&0xFF] for i >= 0x20",
		BodyOffset:  headerSize,
		PeriodBytes: 1 << 24,
		T1:          hex.EncodeToString(k.T1[:]),
		T2:          hex.EncodeToString(k.T2[:]),
		T3:          hex.EncodeToString(k.T3[:]),
		Sources:     sources,
		GeneratedAt: generatedAt,
		SelfCheck: map[string]string{
			"T1": hex.EncodeToString(h1[:]),
			"T2": hex.EncodeToString(h2[:]),
			"T3": hex.EncodeToString(h3[:]),
		},
	}
	raw, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".key.*.tmp")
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
	if _, err := tmp.Write(raw); err != nil {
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

// FetchVolatileKey fetches key.json from the configured volatile repository,
// strictly enforces SHA-256 self_check validation on T1/T2/T3, and caches the
// validated copy locally (mode 0600, best-effort).
func FetchVolatileKey(opts VolatileOptions) (KeyTables, string, error) {
	raw, urlStr, err := fetchVolatileBytes(opts, volatileKeyFilename, volatileMaxKeyBytes)
	if err != nil {
		return KeyTables{}, "", err
	}
	k, err := ParseKeyFileBytes(raw, "volatile:"+urlStr, true)
	if err != nil {
		return KeyTables{}, "", fmt.Errorf("%w: %v", ErrVolatileFetch, err)
	}
	savedTo := ""
	cachePath := strings.TrimSpace(opts.KeyCachePath)
	if cachePath == "" {
		if p, cerr := DefaultKeyCachePath(); cerr == nil {
			cachePath = p
		}
	}
	if cachePath != "" {
		if serr := saveKeyFileAtomic(cachePath, k, nil, time.Now().UTC().Format(time.RFC3339)); serr == nil {
			savedTo = cachePath
		}
	}
	return k, savedTo, nil
}

// FetchVolatileZ8Auth fetches z8_auth.json from the configured volatile
// repository and parses {"auth_append":"<16-hex>"}. Callers MUST verify the
// returned suffix against raw[:20] == SHA1(body || k8) before trusting or
// caching it.
func FetchVolatileZ8Auth(opts VolatileOptions) ([8]byte, string, error) {
	raw, urlStr, err := fetchVolatileBytes(opts, volatileZ8AuthFilename, volatileMaxAuthBytes)
	if err != nil {
		return [8]byte{}, "", err
	}
	k8, err := ParseAuthAppendJSONBytes(raw, "volatile:"+urlStr)
	if err != nil {
		return [8]byte{}, "", fmt.Errorf("%w: %v", ErrVolatileFetch, err)
	}
	return k8, "volatile:" + urlStr, nil
}
