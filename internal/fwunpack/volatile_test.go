// SPDX-License-Identifier: Apache-2.0
package fwunpack

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVolatileKeyAndAuthPrecedenceAndCaching(t *testing.T) {
	layout, synKey, synK8, raw, _ := makeSyntheticZ8Fixture(t)
	plain, err := DecryptLegacy(raw, synKey)
	if err != nil {
		t.Fatalf("DecryptLegacy: %v", err)
	}
	body := plain[headerSize:]

	tmp := t.TempDir()
	// Build canonical key.json and z8_auth.json bytes using clean-room Save helpers.
	srvKeyPath := filepath.Join(tmp, "srv_key.json")
	if err := SaveKeyFile(srvKeyPath, synKey, nil, "2026-12-20T00:00:00Z"); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}
	srvKeyBytes, err := os.ReadFile(srvKeyPath)
	if err != nil {
		t.Fatalf("ReadFile srv_key.json: %v", err)
	}
	srvAuthPath := filepath.Join(tmp, "srv_z8_auth.json")
	if err := SaveAuthAppendFile(srvAuthPath, synK8, "synthetic unit test"); err != nil {
		t.Fatalf("SaveAuthAppendFile: %v", err)
	}
	srvAuthBytes, err := os.ReadFile(srvAuthPath)
	if err != nil {
		t.Fatalf("ReadFile srv_z8_auth.json: %v", err)
	}

	var keyHits atomic.Int32
	var authHits atomic.Int32
	var corruptKey atomic.Bool
	var wrongAuth atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/key.json":
			keyHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if corruptKey.Load() {
				var kf KeyFileJSON
				_ = json.Unmarshal(srvKeyBytes, &kf)
				kf.SelfCheck["T1"] = strings.Repeat("0", 64)
				b, _ := json.Marshal(kf)
				_, _ = w.Write(b)
				return
			}
			_, _ = w.Write(srvKeyBytes)
		case "/z8_auth.json":
			authHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if wrongAuth.Load() {
				_, _ = w.Write([]byte(`{"auth_append":"0102030405060708"}`))
				return
			}
			_, _ = w.Write(srvAuthBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Isolate env vars so developer workstation state never leaks into tests.
	t.Setenv(EnvKeyPath, "")
	t.Setenv(EnvZ8AuthAppend, "")
	t.Setenv(EnvZ8AuthConfig, "")
	t.Setenv(EnvVolatileURL, "")
	t.Setenv(EnvOffline, "")

	// 1. Tier 4 default remote fetch -> validates self_check & outer SHA-1, auto-caches mode 0600!
	keyCache := filepath.Join(tmp, "cache", "key.json")
	authCache := filepath.Join(tmp, "cache", "z8_auth.json")
	volOpts := VolatileOptions{
		VolatileURL:  srv.URL,
		HTTPClient:   srv.Client(),
		KeyCachePath: keyCache,
	}

	kGot, _, _, err := ResolveZ8TablesAndDecryptWithOptions(raw, "", "", volOpts)
	if err != nil {
		t.Fatalf("ResolveZ8TablesAndDecryptWithOptions remote: %v", err)
	}
	if kGot.T1 != synKey.T1 || kGot.T2 != synKey.T2 || kGot.T3 != synKey.T3 {
		t.Fatalf("remote key mismatch")
	}
	if !strings.HasPrefix(kGot.Source, "volatile:"+srv.URL) {
		t.Fatalf("unexpected remote key source %q", kGot.Source)
	}
	if keyHits.Load() != 1 {
		t.Fatalf("expected 1 remote key fetch, got %d", keyHits.Load())
	}
	st, err := os.Stat(keyCache)
	if err != nil {
		t.Fatalf("expected auto-cached key.json at %s: %v", keyCache, err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("auto-cached key.json perm %o != 0600", st.Mode().Perm())
	}

	authOpts := AuthOptions{
		CachePath: authCache,
		Volatile:  volOpts,
	}
	k8Got, authSrc, savedTo, err := ResolveZ8AuthAppend(raw, body, authOpts)
	if err != nil {
		t.Fatalf("ResolveZ8AuthAppend remote: %v", err)
	}
	if k8Got != synK8 {
		t.Fatalf("remote auth mismatch")
	}
	if !strings.HasPrefix(authSrc, "volatile:"+srv.URL) {
		t.Fatalf("unexpected remote auth source %q", authSrc)
	}
	if savedTo != authCache {
		t.Fatalf("expected auth auto-cached to %s, got %q", authCache, savedTo)
	}
	if authHits.Load() != 1 {
		t.Fatalf("expected 1 remote auth fetch, got %d", authHits.Load())
	}
	stA, err := os.Stat(authCache)
	if err != nil || stA.Mode().Perm() != 0o600 {
		t.Fatalf("auto-cached z8_auth.json missing or wrong perm: err=%v", err)
	}

	// 2. Tier 3 local cache beats remote fetch (0 additional HTTP hits)!
	kCached, _, _, err := ResolveZ8TablesAndDecryptWithOptions(raw, "", "", volOpts)
	if err != nil {
		t.Fatalf("ResolveZ8TablesAndDecryptWithOptions cache: %v", err)
	}
	if kCached.Source != keyCache || keyHits.Load() != 1 {
		t.Fatalf("expected local cache hit without HTTP: src=%q hits=%d", kCached.Source, keyHits.Load())
	}
	_, authSrc2, _, err := ResolveZ8AuthAppend(raw, body, authOpts)
	if err != nil || authSrc2 != "cache:"+authCache || authHits.Load() != 1 {
		t.Fatalf("expected local auth cache hit without HTTP: src=%q hits=%d err=%v", authSrc2, authHits.Load(), err)
	}

	// 3. Tier 2 env beats local cache and remote!
	envKey := filepath.Join(tmp, "env_key.json")
	if err := os.WriteFile(envKey, srvKeyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvKeyPath, envKey)
	t.Setenv(EnvZ8AuthAppend, hex.EncodeToString(synK8[:]))
	kEnv, _, _, err := ResolveZ8TablesAndDecryptWithOptions(raw, "", "", volOpts)
	if err != nil || !strings.HasPrefix(kEnv.Source, "env:"+EnvKeyPath) {
		t.Fatalf("expected env key precedence, got src=%q err=%v", kEnv.Source, err)
	}
	_, authEnvSrc, _, err := ResolveZ8AuthAppend(raw, body, authOpts)
	if err != nil || authEnvSrc != "env:"+EnvZ8AuthAppend {
		t.Fatalf("expected env auth precedence, got src=%q err=%v", authEnvSrc, err)
	}

	// 4. Tier 1 explicit CLI flag beats env, cache, and remote!
	flagKey := filepath.Join(tmp, "flag_key.json")
	if err := os.WriteFile(flagKey, srvKeyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	kFlag, _, _, err := ResolveZ8TablesAndDecryptWithOptions(raw, "", flagKey, volOpts)
	if err != nil || kFlag.Source != flagKey {
		t.Fatalf("expected flag key precedence, got src=%q err=%v", kFlag.Source, err)
	}
	authFlagOpts := authOpts
	authFlagOpts.AuthHex = hex.EncodeToString(synK8[:])
	_, authFlagSrc, _, err := ResolveZ8AuthAppend(raw, body, authFlagOpts)
	if err != nil || authFlagSrc != "flag:--auth-hex" {
		t.Fatalf("expected flag auth precedence, got src=%q err=%v", authFlagSrc, err)
	}

	// Clear env vars for Tier 4 rejection & Tier 5 offline fallback tests.
	t.Setenv(EnvKeyPath, "")
	t.Setenv(EnvZ8AuthAppend, "")

	// 5. Bad SHA-256 self_check on remote key.json is strictly rejected (never cached)!
	corruptKey.Store(true)
	badKeyCache := filepath.Join(tmp, "bad_cache", "key.json")
	if _, _, err := FetchVolatileKey(VolatileOptions{
		VolatileURL:  srv.URL,
		HTTPClient:   srv.Client(),
		KeyCachePath: badKeyCache,
	}); err == nil {
		t.Fatalf("expected self_check failure on corrupt remote key.json")
	}
	if _, statErr := os.Stat(badKeyCache); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt remote key.json must NEVER be cached")
	}
	corruptKey.Store(false)

	// 6. Mismatched remote z8_auth.json fails outer SHA-1, is NEVER cached, and falls back to Tier 5 BYOK derivation!
	wrongAuth.Store(true)
	missAuthCache := filepath.Join(tmp, "miss_cache", "z8_auth.json")
	k8Fallback, srcFallback, savedFallback, err := ResolveZ8AuthAppend(raw, body, AuthOptions{
		CachePath: missAuthCache,
		Volatile: VolatileOptions{
			VolatileURL: srv.URL,
			HTTPClient:  srv.Client(),
		},
	})
	if err != nil {
		t.Fatalf("expected Tier 5 BYOK fallback on mismatched remote auth: %v", err)
	}
	if k8Fallback != synK8 || srcFallback != "derived:byok-in-memory" || savedFallback != "" {
		t.Fatalf("unexpected fallback result: src=%q saved=%q", srcFallback, savedFallback)
	}
	if _, statErr := os.Stat(missAuthCache); !os.IsNotExist(statErr) {
		t.Fatalf("mismatched remote z8_auth.json must NEVER be cached")
	}
	wrongAuth.Store(false)

	// 7. --offline and NKNOPEN_OFFLINE=1 perform ZERO HTTP requests and fall back to BYOK cleanly!
	beforeK, beforeA := keyHits.Load(), authHits.Load()
	offCache := filepath.Join(tmp, "offline_cache", "z8_auth.json")
	_, offAuthSrc, _, err := ResolveZ8AuthAppend(raw, body, AuthOptions{
		CachePath: offCache,
		Volatile: VolatileOptions{
			VolatileURL: srv.URL,
			Offline:     true,
			HTTPClient:  srv.Client(),
		},
	})
	if err != nil || offAuthSrc != "derived:byok-in-memory" || authHits.Load() != beforeA {
		t.Fatalf("offline flag failed: src=%q hits=%d->%d err=%v", offAuthSrc, beforeA, authHits.Load(), err)
	}

	t.Setenv(EnvOffline, "1")
	t.Setenv(EnvVolatileURL, srv.URL)
	if _, err := ResolveKeyWithOptions("", "", VolatileOptions{
		HTTPClient:   srv.Client(),
		KeyCachePath: filepath.Join(tmp, "none", "key.json"),
	}); err == nil {
		t.Fatalf("expected ErrKeyNotFound when offline with no local key/dir")
	}
	if keyHits.Load() != beforeK {
		t.Fatalf("NKNOPEN_OFFLINE=1 still sent HTTP request (hits %d -> %d)", beforeK, keyHits.Load())
	}

	// 8. End-to-end checkZ8WithLayout using NKNOPEN_VOLATILE_URL env override!
	t.Setenv(EnvOffline, "")
	t.Setenv(EnvVolatileURL, srv.URL)
	e2eKeyCache := filepath.Join(tmp, "e2e_cache", "key.json")
	e2eAuthCache := filepath.Join(tmp, "e2e_cache", "z8_auth.json")
	rep, err := checkZ8WithLayout(layout, raw, nil, "", "", AuthOptions{
		CachePath: e2eAuthCache,
		Volatile: VolatileOptions{
			HTTPClient:   srv.Client(),
			KeyCachePath: e2eKeyCache,
		},
	})
	if err != nil {
		t.Fatalf("checkZ8WithLayout with NKNOPEN_VOLATILE_URL failed: %v", err)
	}
	if !rep.OuterSHA1OK || !rep.WhitelistOK || !strings.HasPrefix(rep.KeySource, "volatile:"+srv.URL) || !strings.HasPrefix(rep.AuthSource, "volatile:"+srv.URL) {
		t.Fatalf("unexpected e2e check report: key=%q auth=%q sha1=%v wl=%v", rep.KeySource, rep.AuthSource, rep.OuterSHA1OK, rep.WhitelistOK)
	}

	// 9. Reject disallowed URL schemes (SSRF/file:// guard).
	if _, err := ValidateVolatileBaseURL("file:///etc/passwd"); err == nil {
		t.Fatalf("expected file:// volatile URL to be rejected")
	}
	if DefaultVolatileURL != "https://raw.githubusercontent.com/A2Sumie/NijiN.nknvolatile/main" {
		t.Fatalf("DefaultVolatileURL mismatch: %q", DefaultVolatileURL)
	}
}
