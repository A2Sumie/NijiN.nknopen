// SPDX-License-Identifier: Apache-2.0
package i18n

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultEnglishAndZhCNSwitch(t *testing.T) {
	t.Cleanup(func() {
		SetSearchDirs(nil)
		_ = SetLocale(DefaultLocale)
	})

	if err := SetLocale(DefaultLocale); err != nil {
		t.Fatalf("SetLocale(en): %v", err)
	}
	if got := Locale(); got != "en" {
		t.Fatalf("expected default locale en, got %q", got)
	}
	if got := T("gui.tab.ptp"); got != "PTP" {
		t.Fatalf("expected English gui.tab.ptp, got %q", got)
	}
	if got := Tf("cli.info.checks", 80); got != "Regression checks: 80" {
		t.Fatalf("unexpected Tf output: %q", got)
	}
	if got := Replace("gui.log.exit_fail", "code", "2"); got != "Exit 2" {
		t.Fatalf("unexpected Replace output: %q", got)
	}

	if err := SetLocale("zh_cn"); err != nil {
		t.Fatalf("SetLocale(zh_cn): %v", err)
	}
	if got := Locale(); got != "zh-CN" {
		t.Fatalf("expected normalized zh-CN, got %q", got)
	}
	if got := T("gui.tab.ptp"); got != "PTP 直连" {
		t.Fatalf("expected Chinese gui.tab.ptp, got %q", got)
	}
	if got := T("nonexistent.key"); got != "nonexistent.key" {
		t.Fatalf("unknown key should return itself, got %q", got)
	}
}

func TestExternalOverrideAndDropInLocale(t *testing.T) {
	tmp := t.TempDir()
	t.Cleanup(func() {
		SetSearchDirs(nil)
		_ = SetLocale(DefaultLocale)
	})

	// Override an existing English key and add a new drop-in locale "ja".
	if err := os.WriteFile(filepath.Join(tmp, "en.json"), []byte(`{"gui.tab.ptp":"PTP Custom Override"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "ja.json"), []byte(`{"meta.code":"ja","meta.name":"Japanese","meta.native_name":"日本語","gui.tab.ptp":"PTP サービス"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	SetSearchDirs([]string{tmp})

	if err := SetLocale("en"); err != nil {
		t.Fatalf("SetLocale(en): %v", err)
	}
	if got := T("gui.tab.ptp"); got != "PTP Custom Override" {
		t.Fatalf("expected external override, got %q", got)
	}
	// Non-overridden key must still come from embedded English base.
	if got := T("gui.tab.card"); got != "Card Prep" {
		t.Fatalf("expected embedded fallback for non-overridden key, got %q", got)
	}

	avail := AvailableLocales()
	foundJa := false
	for _, c := range avail {
		if c == "ja" {
			foundJa = true
		}
	}
	if !foundJa {
		t.Fatalf("expected AvailableLocales to include drop-in ja, got %v", avail)
	}

	if err := SetLocale("ja"); err != nil {
		t.Fatalf("SetLocale(ja): %v", err)
	}
	if got := T("gui.tab.ptp"); got != "PTP サービス" {
		t.Fatalf("expected ja translation, got %q", got)
	}
	// Unspecified key in ja.json must fall back to English.
	if got := T("gui.tab.backup"); got != "SAPP Backup" {
		t.Fatalf("expected English fallback for missing ja key, got %q", got)
	}
}

func TestInitFromEnv(t *testing.T) {
	t.Cleanup(func() {
		SetSearchDirs(nil)
		_ = SetLocale(DefaultLocale)
	})
	t.Setenv("NKNOPEN_LANG", "")
	if got := InitFromEnv(); got != "en" {
		t.Fatalf("expected en when NKNOPEN_LANG empty, got %q", got)
	}
	t.Setenv("NKNOPEN_LANG", "zh-CN")
	if got := InitFromEnv(); got != "zh-CN" {
		t.Fatalf("expected zh-CN from NKNOPEN_LANG, got %q", got)
	}
}

func TestCanonicalLocalesSyncedFlatCleanAndSilent(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	enPath := filepath.Join(repoRoot, "locales", "en.json")
	zhPath := filepath.Join(repoRoot, "locales", "zh-CN.json")

	enDisk, err := os.ReadFile(enPath)
	if err != nil {
		t.Fatalf("read %s: %v", enPath, err)
	}
	zhDisk, err := os.ReadFile(zhPath)
	if err != nil {
		t.Fatalf("read %s: %v", zhPath, err)
	}

	// Verify embedded copies match canonical root locales byte-for-byte.
	enEmb, err := embeddedLocales.ReadFile("locales/en.json")
	if err != nil {
		t.Fatalf("read embedded en.json: %v", err)
	}
	zhEmb, err := embeddedLocales.ReadFile("locales/zh-CN.json")
	if err != nil {
		t.Fatalf("read embedded zh-CN.json: %v", err)
	}
	if !bytes.Equal(enDisk, enEmb) {
		t.Fatalf("internal/i18n/locales/en.json drifted from locales/en.json")
	}
	if !bytes.Equal(zhDisk, zhEmb) {
		t.Fatalf("internal/i18n/locales/zh-CN.json drifted from locales/zh-CN.json")
	}
	for _, pair := range [][2]string{
		{filepath.Join(repoRoot, "android", "res", "raw", "locale_en.json"), enPath},
		{filepath.Join(repoRoot, "android", "res", "raw", "locale_zh_cn.json"), zhPath},
		{filepath.Join(repoRoot, "mobile", "webusb", "locales", "en.json"), enPath},
		{filepath.Join(repoRoot, "mobile", "webusb", "locales", "zh-CN.json"), zhPath},
	} {
		got, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatalf("read synced locale %s: %v", pair[0], err)
		}
		want, _ := os.ReadFile(pair[1])
		if !bytes.Equal(got, want) {
			t.Fatalf("%s drifted from %s", pair[0], pair[1])
		}
	}

	// Verify strictly flat JSON (no nested objects/arrays) and identical key sets.
	checkFlat := func(name string, raw []byte) map[string]string {
		var generic map[string]any
		if err := json.Unmarshal(raw, &generic); err != nil {
			t.Fatalf("%s invalid JSON: %v", name, err)
		}
		flat := make(map[string]string, len(generic))
		for k, v := range generic {
			s, ok := v.(string)
			if !ok {
				t.Fatalf("%s key %q is not a flat string (got %T)", name, k, v)
			}
			if strings.TrimSpace(s) == "" {
				t.Fatalf("%s key %q has empty value", name, k)
			}
			flat[k] = s
		}
		return flat
	}

	enMap := checkFlat("en.json", enDisk)
	zhMap := checkFlat("zh-CN.json", zhDisk)
	for k := range enMap {
		if _, ok := zhMap[k]; !ok {
			t.Errorf("key %q missing in locales/zh-CN.json", k)
		}
	}
	for k := range zhMap {
		if _, ok := enMap[k]; !ok {
			t.Errorf("key %q missing in locales/en.json", k)
		}
	}

	// Verify zero color emojis and zero disallowed symbols in shared locale catalogs.
	for _, tc := range []struct {
		name string
		data map[string]string
	}{
		{"en.json", enMap},
		{"zh-CN.json", zhMap},
	} {
		for k, v := range tc.data {
			for _, r := range v {
				if (r >= 0x1F300 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF) {
					t.Errorf("color emoji/pictograph U+%04X found in %s[%q]", r, tc.name, k)
				}
			}
		}
	}
}
