// SPDX-License-Identifier: Apache-2.0
// Package i18n implements native-English-by-default localization backed by
// flat UTF-8 JSON catalogs (locales/<lang>.json) with //go:embed fallback and
// external drop-in overrides beside the executable or via NKNOPEN_LOCALES_DIR.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// DefaultLocale is native English.
const DefaultLocale = "en"

//go:embed locales/*.json
var embeddedLocales embed.FS

// LocaleInfo describes a discovered locale catalog.
type LocaleInfo struct {
	Code       string
	Name       string
	NativeName string
	Source     string // "embedded" | "external" | "embedded+external"
}

var (
	mu           sync.RWMutex
	activeLocale = DefaultLocale
	baseCatalog  map[string]string
	activeMap    map[string]string
	extraDirs    []string // optional test/caller-injected override directories
)

func init() {
	baseCatalog = mustLoadEmbedded(DefaultLocale)
	_ = SetLocale(DefaultLocale)
}

func mustLoadEmbedded(code string) map[string]string {
	m, err := loadEmbedded(code)
	if err != nil {
		return map[string]string{}
	}
	return m
}

func loadEmbedded(code string) (map[string]string, error) {
	data, err := embeddedLocales.ReadFile("locales/" + code + ".json")
	if err != nil {
		return nil, err
	}
	return parseFlatJSON(data)
}

func parseFlatJSON(data []byte) (map[string]string, error) {
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return map[string]string{}, nil
	}
	return raw, nil
}

// NormalizeLocale canonicalizes user-supplied locale strings (e.g. "zh",
// "zh_cn", "en-US") while preserving arbitrary drop-in codes such as "ja" or "de".
func NormalizeLocale(lang string) string {
	s := strings.TrimSpace(lang)
	if s == "" || strings.EqualFold(s, "default") || strings.EqualFold(s, "c") || strings.EqualFold(s, "posix") {
		return DefaultLocale
	}
	// Strip encoding/modifier suffixes like ".UTF-8" or "@euro".
	if i := strings.IndexAny(s, ".@"); i >= 0 {
		s = s[:i]
	}
	s = strings.ReplaceAll(s, "_", "-")
	lower := strings.ToLower(s)
	switch lower {
	case "en", "en-us", "en-gb", "english":
		return "en"
	case "zh", "zh-cn", "zh-hans", "zh-hans-cn", "chinese":
		return "zh-CN"
	}
	// Match against discovered locale codes case-insensitively.
	for _, code := range availableLocaleCodesLocked(false) {
		if strings.EqualFold(code, s) {
			return code
		}
	}
	// Prevent path traversal in custom codes.
	if strings.ContainsAny(s, `/\`) || strings.Contains(s, "..") {
		return DefaultLocale
	}
	return s
}

// SearchDirs returns external locale directory candidates in priority order.
func SearchDirs() []string {
	mu.RLock()
	injected := append([]string(nil), extraDirs...)
	mu.RUnlock()
	return searchDirsFrom(injected)
}

func searchDirsFrom(injected []string) []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if seen[clean] {
			return
		}
		seen[clean] = true
		dirs = append(dirs, clean)
	}
	for _, d := range injected {
		add(d)
	}
	if envDir := os.Getenv("NKNOPEN_LOCALES_DIR"); envDir != "" {
		add(envDir)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		add(filepath.Join(exeDir, "locales"))
		add(filepath.Join(exeDir, "..", "Resources", "locales"))
	}
	add("locales")
	return dirs
}

// SetSearchDirs overrides additional top-priority search directories (primarily for tests).
func SetSearchDirs(dirs []string) {
	mu.Lock()
	extraDirs = append([]string(nil), dirs...)
	cur := activeLocale
	mu.Unlock()
	_ = SetLocale(cur)
}

// InitFromEnv selects the locale from NKNOPEN_LANG if set, otherwise defaults to "en".
func InitFromEnv() string {
	lang := strings.TrimSpace(os.Getenv("NKNOPEN_LANG"))
	if lang == "" {
		_ = SetLocale(DefaultLocale)
		return DefaultLocale
	}
	if err := SetLocale(lang); err != nil {
		_ = SetLocale(DefaultLocale)
		return DefaultLocale
	}
	return Locale()
}

// SetLocale activates the requested locale. Native English ("en") is loaded
// first as fallback, then embedded <lang>.json (if present), then any external
// override <dir>/<lang>.json found in SearchDirs() (merging lowest-to-highest
// priority so NKNOPEN_LOCALES_DIR wins over ./locales).
func SetLocale(lang string) error {
	mu.Lock()
	defer mu.Unlock()
	return setLocaleLocked(lang)
}

func setLocaleLocked(lang string) error {
	code := normalizeLocked(lang)
	dirs := searchDirsFrom(extraDirs)

	// Start from embedded English base, then apply external en.json overrides if present.
	merged := make(map[string]string, len(baseCatalog))
	for k, v := range baseCatalog {
		merged[k] = v
	}

	foundTarget := (code == DefaultLocale)
	if code != DefaultLocale {
		if emb, err := loadEmbedded(code); err == nil {
			for k, v := range emb {
				merged[k] = v
			}
			foundTarget = true
		}
	}

	// Apply external overrides in reverse priority order so highest-priority dir wins.
	for i := len(dirs) - 1; i >= 0; i-- {
		p := filepath.Join(dirs[i], code+".json")
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		ext, err := parseFlatJSON(data)
		if err != nil {
			return fmt.Errorf("invalid locale file %s: %w", p, err)
		}
		for k, v := range ext {
			merged[k] = v
		}
		foundTarget = true
	}

	if !foundTarget {
		return fmt.Errorf("locale %q not found", lang)
	}
	activeLocale = code
	activeMap = merged
	return nil
}

func normalizeLocked(lang string) string {
	s := strings.TrimSpace(lang)
	if s == "" || strings.EqualFold(s, "default") || strings.EqualFold(s, "c") || strings.EqualFold(s, "posix") {
		return DefaultLocale
	}
	if i := strings.IndexAny(s, ".@"); i >= 0 {
		s = s[:i]
	}
	s = strings.ReplaceAll(s, "_", "-")
	switch strings.ToLower(s) {
	case "en", "en-us", "en-gb", "english":
		return "en"
	case "zh", "zh-cn", "zh-hans", "zh-hans-cn", "chinese":
		return "zh-CN"
	}
	for _, code := range availableLocaleCodesLocked(true) {
		if strings.EqualFold(code, s) {
			return code
		}
	}
	if strings.ContainsAny(s, `/\`) || strings.Contains(s, "..") {
		return DefaultLocale
	}
	return s
}

// Locale returns the currently active locale code (e.g. "en" or "zh-CN").
func Locale() string {
	mu.RLock()
	defer mu.RUnlock()
	return activeLocale
}

// T looks up key in the active catalog, falling back to embedded English and
// finally returning key itself if unknown.
func T(key string) string {
	mu.RLock()
	if v, ok := activeMap[key]; ok {
		mu.RUnlock()
		return v
	}
	if v, ok := baseCatalog[key]; ok {
		mu.RUnlock()
		return v
	}
	mu.RUnlock()
	return key
}

// Tf looks up key and formats it with fmt.Sprintf.
func Tf(key string, args ...any) string {
	return fmt.Sprintf(T(key), args...)
}

// Replace looks up key and replaces "{name}" tokens using alternating key/value pairs.
func Replace(key string, kv ...string) string {
	s := T(key)
	for i := 0; i+1 < len(kv); i += 2 {
		s = strings.ReplaceAll(s, "{"+kv[i]+"}", kv[i+1])
	}
	return s
}

// AvailableLocales returns all discovered locale codes across embedded and
// external locale directories, with "en" first, "zh-CN" second (if present),
// followed by any drop-in locales in alphabetical order.
func AvailableLocales() []string {
	mu.RLock()
	defer mu.RUnlock()
	return availableLocaleCodesLocked(true)
}

func availableLocaleCodesLocked(alreadyLocked bool) []string {
	var injected []string
	if alreadyLocked {
		injected = extraDirs
	} else {
		mu.RLock()
		injected = append([]string(nil), extraDirs...)
		mu.RUnlock()
	}

	seen := map[string]bool{}
	if entries, err := fs.ReadDir(embeddedLocales, "locales"); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				seen[strings.TrimSuffix(e.Name(), ".json")] = true
			}
		}
	}
	for _, dir := range searchDirsFrom(injected) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
				code := strings.TrimSuffix(e.Name(), ".json")
				if code != "" && !strings.HasPrefix(code, ".") {
					seen[code] = true
				}
			}
		}
	}
	var out []string
	if seen["en"] {
		out = append(out, "en")
		delete(seen, "en")
	}
	if seen["zh-CN"] {
		out = append(out, "zh-CN")
		delete(seen, "zh-CN")
	}
	var rest []string
	for k := range seen {
		rest = append(rest, k)
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// DescribeLocales returns metadata for every discovered locale.
func DescribeLocales() []LocaleInfo {
	codes := AvailableLocales()
	dirs := SearchDirs()
	out := make([]LocaleInfo, 0, len(codes))
	for _, code := range codes {
		info := LocaleInfo{Code: code, Name: code, NativeName: code}
		hasEmb := false
		hasExt := false
		if emb, err := loadEmbedded(code); err == nil {
			hasEmb = true
			if v := emb["meta.name"]; v != "" {
				info.Name = v
			}
			if v := emb["meta.native_name"]; v != "" {
				info.NativeName = v
			}
		}
		for i := len(dirs) - 1; i >= 0; i-- {
			if data, err := os.ReadFile(filepath.Join(dirs[i], code+".json")); err == nil {
				if ext, err := parseFlatJSON(data); err == nil {
					hasExt = true
					if v := ext["meta.name"]; v != "" {
						info.Name = v
					}
					if v := ext["meta.native_name"]; v != "" {
						info.NativeName = v
					}
				}
			}
		}
		switch {
		case hasEmb && hasExt:
			info.Source = "embedded+external"
		case hasExt:
			info.Source = "external"
		default:
			info.Source = "embedded"
		}
		out = append(out, info)
	}
	return out
}
