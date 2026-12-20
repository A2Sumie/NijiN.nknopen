// SPDX-License-Identifier: Apache-2.0
// Mounted card root verification for EXPEED 7 SAPP rescue, auto-backup,
// offline EG/stub recovery, and Z 8 external NKNMOD.BIN deployments.
package cardprep

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"nknopen/internal/sappimg"
	"nknopen/internal/z8"
)

// CardVerifyReport summarizes the readiness and integrity of all boot/recovery/mod
// artifacts staged at a mounted memory card root.
type CardVerifyReport struct {
	MountRoot      string
	SAPPFiles      []string
	SAPPValid      bool
	SAPPModel      string
	SAPPHeader     *sappimg.HeaderInfo
	HasOfflineRec  bool
	OfflineRecOK   bool
	OfflineRecDesc string
	HasAutoBackup  bool
	AutoBackupDesc string
	HasMLStub      bool
	MLStubOK       bool
	MLStubDesc     string
	DumpCount      int
	LatestDump     string
	TouchUIReady   bool
	HasNKNMod      bool
	NKNModOK       bool
	NKNModDesc     string
	HasNKNProbe    bool
	NKNProbeOK     bool
	NKNProbeDesc   string
	HasNKNAcm      bool
	NKNAcmOK       bool
	NKNAcmDesc     string
	HasFWKey       bool
	FWKeyFile      string
	OfficialPkgs   []string
	BootChordHint  string
	Issues         []string
	Warnings       []string
}

// VerifyCardMount inspects a mounted card root directory and checks SAPPLED*.BIN,
// NKNREC.TXT + EG_STOCK.BIN / ML_STUB.BIN, NKNBKP.TXT / NKNBKP.DON, and NKNMOD.BIN.
func VerifyCardMount(mountRoot string) (CardVerifyReport, error) {
	resolved, err := resolveMountRoot(mountRoot)
	if err != nil {
		return CardVerifyReport{}, err
	}
	rep := CardVerifyReport{MountRoot: resolved}

	entries, err := os.ReadDir(resolved)
	if err != nil {
		return rep, err
	}

	byUpper := make(map[string]string, len(entries))
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		up := strings.ToUpper(name)
		byUpper[up] = name
		if IsValidSAPPBootName(name) {
			rep.SAPPFiles = append(rep.SAPPFiles, name)
		}
		if up == "KEY.JSON" || up == "KEY.JSN" || up == "NKNKEY.BIN" {
			if !rep.HasFWKey {
				rep.HasFWKey = true
				rep.FWKeyFile = name
			}
		} else if strings.HasSuffix(up, ".BIN") && !isReservedCardBin(up) {
			if isLegacyNikonPkgFile(filepath.Join(resolved, name)) {
				rep.OfficialPkgs = append(rep.OfficialPkgs, name)
			}
		}
	}
	sort.Strings(rep.SAPPFiles)
	sort.Strings(rep.OfficialPkgs)

	// 1. Check SAPPLED*.BIN boot payload(s).
	if len(rep.SAPPFiles) == 0 {
		rep.Issues = append(rep.Issues, "missing SAPPLED.BIN at card root (stage with `sapp card-stage`)")
	} else {
		if len(rep.SAPPFiles) > 1 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("multiple SAPPLED*.BIN files at root (%s) — BootFW may pick the wrong one; re-run card-stage to park extras", strings.Join(rep.SAPPFiles, ", ")))
		}
		firstPath := filepath.Join(resolved, rep.SAPPFiles[0])
		raw, rerr := os.ReadFile(firstPath)
		if rerr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("read %s failed: %v", rep.SAPPFiles[0], rerr))
		} else if hinfo, verr := sappimg.VerifySAPPAllowCustom(raw); verr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid SAPP header: %v", rep.SAPPFiles[0], verr))
		} else {
			rep.SAPPValid = true
			rep.SAPPModel = hinfo.ModelName
			hCopy := hinfo
			rep.SAPPHeader = &hCopy
			if m, ok := sappimg.ModelByName(hinfo.ModelName); ok {
				rep.BootChordHint = fmt.Sprintf("%s: %s | hold [%s] while powering ON (~2s)", m.Name, m.CardSlot, m.EntryChord)
			}
		}
	}

	// 2. Check NKNREC.TXT + referenced EG/stub image SHA-256 & validation.
	if recName, ok := byUpper[OfflineManifestName]; ok {
		rep.HasOfflineRec = true
		recRaw, rerr := os.ReadFile(filepath.Join(resolved, recName))
		if rerr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("read %s failed: %v", recName, rerr))
		} else if mf, perr := ParseRecoveryManifest(recRaw); perr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid: %v", recName, perr))
		} else {
			if rep.SAPPValid && rep.SAPPModel != "" && !strings.HasPrefix(rep.SAPPModel, "CUSTOM(") &&
				mf.Model != "" && !strings.EqualFold(mf.Model, "ANY") && !strings.EqualFold(rep.SAPPModel, mf.Model) {
				rep.Issues = append(rep.Issues, fmt.Sprintf("model mismatch: %s is %s but %s targets MODEL=%s", rep.SAPPFiles[0], rep.SAPPModel, recName, mf.Model))
			}
			if mf.Action == "FLASH_PKG" {
			targetPkg := mf.Image
			if strings.EqualFold(targetPkg, "AUTO") {
				if len(rep.OfficialPkgs) == 1 {
					targetPkg = rep.OfficialPkgs[0]
				} else if len(rep.OfficialPkgs) == 0 {
					rep.Issues = append(rep.Issues, "NKNREC.TXT ACTION=FLASH_PKG but no legacy official .bin package found at card root")
				} else {
					rep.Issues = append(rep.Issues, fmt.Sprintf("NKNREC.TXT ACTION=FLASH_PKG IMAGE=AUTO ambiguous (%d official .bin packages)", len(rep.OfficialPkgs)))
				}
			}
			if !rep.HasFWKey {
				rep.Issues = append(rep.Issues, "NKNREC.TXT ACTION=FLASH_PKG requires external key.json (or NKNKEY.BIN) at card root")
			} else if targetPkg != "" && !strings.EqualFold(targetPkg, "AUTO") {
				if actual, ok2 := byUpper[strings.ToUpper(targetPkg)]; ok2 {
					targetPkg = actual
				}
				pkgRaw, eerr := os.ReadFile(filepath.Join(resolved, targetPkg))
				if eerr != nil {
					rep.Issues = append(rep.Issues, fmt.Sprintf("NKNREC.TXT references missing package %s", targetPkg))
				} else if mf.SHA256 != "" {
					sum := sha256.Sum256(pkgRaw)
					if hex.EncodeToString(sum[:]) != mf.SHA256 {
						rep.Issues = append(rep.Issues, fmt.Sprintf("%s SHA-256 mismatch against NKNREC.TXT", targetPkg))
					} else {
						rep.OfflineRecOK = true
						rep.OfflineRecDesc = fmt.Sprintf("MODEL=%s ACTION=FLASH_PKG IMAGE=%s (%dB, key=%s, SHA256 verified)", mf.Model, targetPkg, len(pkgRaw), rep.FWKeyFile)
					}
				} else {
					rep.OfflineRecOK = true
					rep.OfflineRecDesc = fmt.Sprintf("MODEL=%s ACTION=FLASH_PKG IMAGE=%s (%dB, key=%s)", mf.Model, targetPkg, len(pkgRaw), rep.FWKeyFile)
				}
			}
		} else if mf.Action == "UNINSTALL_STUB" {
			rep.OfflineRecOK = true
			rep.OfflineRecDesc = fmt.Sprintf("MODEL=%s ACTION=UNINSTALL_STUB (8 KiB surgical restore to stock)", mf.Model)
		} else if mf.Action == "INSTALL_STUB" {
			imgReal := mf.Image
			if actual, ok2 := byUpper[strings.ToUpper(mf.Image)]; ok2 {
				imgReal = actual
			}
			stubRaw, serr := os.ReadFile(filepath.Join(resolved, imgReal))
			if serr != nil {
				rep.Issues = append(rep.Issues, fmt.Sprintf("NKNREC.TXT references missing stub %s", mf.Image))
			} else if len(stubRaw) < 4 || len(stubRaw) > 4096 || len(stubRaw)%4 != 0 {
				rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid stub size %dB (want 4..4096B)", imgReal, len(stubRaw)))
			} else {
				sum := sha256.Sum256(stubRaw)
				if hex.EncodeToString(sum[:]) != mf.SHA256 {
					rep.Issues = append(rep.Issues, fmt.Sprintf("%s SHA-256 mismatch against NKNREC.TXT", imgReal))
				} else {
					rep.OfflineRecOK = true
					rep.OfflineRecDesc = fmt.Sprintf("MODEL=%s ACTION=INSTALL_STUB IMAGE=%s (%dB, SHA256 verified)", mf.Model, imgReal, len(stubRaw))
				}
			}
		} else {
			imgReal := mf.Image
			if actual, ok2 := byUpper[strings.ToUpper(mf.Image)]; ok2 {
				imgReal = actual
			}
			egRaw, eerr := os.ReadFile(filepath.Join(resolved, imgReal))
			if eerr != nil {
				rep.Issues = append(rep.Issues, fmt.Sprintf("NKNREC.TXT references missing image %s", mf.Image))
			} else {
				sum := sha256.Sum256(egRaw)
				gotHex := hex.EncodeToString(sum[:])
				if gotHex != mf.SHA256 {
					rep.Issues = append(rep.Issues, fmt.Sprintf("%s SHA-256 mismatch against NKNREC.TXT", imgReal))
				} else if isLegacyNikonPkgBytes(egRaw) {
					if !rep.HasFWKey {
						rep.Issues = append(rep.Issues, fmt.Sprintf("%s is an official Nikon .bin package — place key.json (or NKNKEY.BIN) at card root for nknboot", imgReal))
					} else {
						rep.OfflineRecOK = true
						rep.OfflineRecDesc = fmt.Sprintf("MODEL=%s IMAGE=%s (official .bin, %dB, key=%s, SHA256 verified)", mf.Model, imgReal, len(egRaw), rep.FWKeyFile)
					}
				} else if egInfo, verr := sappimg.ValidateEG(mf.Model, egRaw); verr != nil {
					rep.Issues = append(rep.Issues, fmt.Sprintf("%s fails EG validation for %s: %v", imgReal, mf.Model, verr))
				} else {
					rep.OfflineRecOK = true
					rep.OfflineRecDesc = fmt.Sprintf("MODEL=%s IMAGE=%s (%dB payload, CRC16=%v, SHA256 verified)", mf.Model, imgReal, egInfo.PayloadSize, egInfo.HasCRC16)
				}
			}
		}
		}
	}

	// 3. Check NKNBKP.TXT / completed NKNBKP.DON. Read-only dump triggers
	// never block on MODEL mismatch (runtime auto-detects live hardware).
	if bkpName, ok := byUpper[BackupTriggerName]; ok {
		rep.HasAutoBackup = true
		if raw, rerr := os.ReadFile(filepath.Join(resolved, bkpName)); rerr == nil {
			scope, model := parseSimpleKV(string(raw), "SCOPE"), parseSimpleKV(string(raw), "MODEL")
			copies := parseSimpleKV(string(raw), "NAND_COPIES")
			if copies == "" {
				copies = "1"
			}
			if _, serr := NormalizeBackupScope(scope); serr != nil {
				rep.Issues = append(rep.Issues, fmt.Sprintf("%s has invalid SCOPE=%q", bkpName, scope))
			} else {
				rep.AutoBackupDesc = fmt.Sprintf("ARMED (%s: MODEL=%s SCOPE=%s NAND_COPIES=%s)", bkpName, model, scope, copies)
				if rep.SAPPValid && rep.SAPPModel != "" && !strings.HasPrefix(rep.SAPPModel, "CUSTOM(") &&
					model != "" && !strings.EqualFold(model, "ANY") && !strings.EqualFold(rep.SAPPModel, model) {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("note: %s is %s while %s has MODEL=%s (read-only dump will still run safely)", rep.SAPPFiles[0], rep.SAPPModel, bkpName, model))
				}
			}
		}
	} else if doneName, ok := byUpper["NKNBKP.DON"]; ok {
		rep.HasAutoBackup = true
		rep.AutoBackupDesc = fmt.Sprintf("COMPLETED (%s present; re-write NKNBKP.TXT to run again)", doneName)
	} else {
		detectExtraAutoBackup(resolved, byUpper, &rep)
	}

	// 3b. Check standalone ML_STUB.BIN + companion ML_STUB.TXT descriptor & NKNDUMP/DUMPxxxx/.
	if stubName, ok := byUpper[OfflineStubImageName]; ok {
		rep.HasMLStub = true
		raw, rerr := os.ReadFile(filepath.Join(resolved, stubName))
		if rerr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("read %s failed: %v", stubName, rerr))
		} else if len(raw) < 4 || len(raw) > 4096 || len(raw)%4 != 0 {
			rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid size %dB (want 4..4096B, 4B aligned)", stubName, len(raw)))
		} else {
			rep.MLStubOK = true
			if descName, dok := byUpper[OfflineStubDescName]; dok {
				rep.MLStubDesc = fmt.Sprintf("READY (%s %dB + %s descriptor)", stubName, len(raw), descName)
			} else {
				rep.MLStubDesc = fmt.Sprintf("PARTIAL (%s %dB — missing %s descriptor)", stubName, len(raw), OfflineStubDescName)
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s present without %s descriptor (SAPP will block patching until %s is staged)", stubName, OfflineStubDescName, OfflineStubDescName))
			}
		}
	}
	// Check unified NKNMOD/DUMP/DUMPxxxx/ and legacy NKNDUMP/DUMPxxxx/ folders.
	var dumpEntries []string
	var nknmodDirName string
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		if strings.EqualFold(ent.Name(), z8.CardParentDir) {
			nknmodDirName = ent.Name()
			if subs, serr := os.ReadDir(filepath.Join(resolved, ent.Name())); serr == nil {
				for _, sd := range subs {
					if sd.IsDir() && strings.EqualFold(sd.Name(), "DUMP") {
						if dsubs, derr := os.ReadDir(filepath.Join(resolved, ent.Name(), sd.Name())); derr == nil {
							for _, d := range dsubs {
								up := strings.ToUpper(d.Name())
								if d.IsDir() && len(up) == 8 && strings.HasPrefix(up, "DUMP") {
									dumpEntries = append(dumpEntries, ent.Name()+"/"+sd.Name()+"/"+d.Name())
								}
							}
						}
					}
				}
			}
		} else if strings.EqualFold(ent.Name(), "NKNDUMP") {
			if subs, serr := os.ReadDir(filepath.Join(resolved, ent.Name())); serr == nil {
				for _, sub := range subs {
					up := strings.ToUpper(sub.Name())
					if sub.IsDir() && len(up) == 8 && strings.HasPrefix(up, "DUMP") {
						dumpEntries = append(dumpEntries, ent.Name()+"/"+sub.Name())
					}
				}
			}
		}
	}
	sort.Strings(dumpEntries)
	rep.DumpCount = len(dumpEntries)
	if len(dumpEntries) > 0 {
		rep.LatestDump = dumpEntries[len(dumpEntries)-1]
	}
	_, hasArmedBkp := byUpper[BackupTriggerName]
	rep.TouchUIReady = rep.SAPPValid && strings.EqualFold(rep.SAPPModel, "Z8") && !rep.HasOfflineRec && !hasArmedBkp

	// 4. Check NKNMOD.BIN, NKNPROBE.BIN, and NKNACM.BIN ("NKNM" v1 + IEEE CRC-32)
	// preferring unified NKNMOD/ parent folder with legacy card-root read fallback.
	nknmodByUpper := make(map[string]string)
	if nknmodDirName != "" {
		if mEnts, merr := os.ReadDir(filepath.Join(resolved, nknmodDirName)); merr == nil {
			for _, me := range mEnts {
				if !me.IsDir() {
					nknmodByUpper[strings.ToUpper(me.Name())] = me.Name()
				}
			}
		}
	}
	resolveNKNBin := func(upName string) (string, string, bool) {
		if nknmodDirName != "" {
			if name, ok := nknmodByUpper[upName]; ok {
				return filepath.Join(resolved, nknmodDirName, name), nknmodDirName + "/" + name, true
			}
		}
		if name, ok := byUpper[upName]; ok {
			return filepath.Join(resolved, name), name, true
		}
		return "", "", false
	}

	if fullP, label, ok := resolveNKNBin("NKNMOD.BIN"); ok {
		rep.HasNKNMod = true
		raw, rerr := os.ReadFile(fullP)
		if rerr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("read %s failed: %v", label, rerr))
		} else if desc, merr := verifyNKNModBytes(raw); merr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid: %v", label, merr))
		} else {
			rep.NKNModOK = true
			rep.NKNModDesc = desc
		}
	}
	if fullP, label, ok := resolveNKNBin(z8.NKNProbeFileName); ok {
		rep.HasNKNProbe = true
		raw, rerr := os.ReadFile(fullP)
		if rerr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("read %s failed: %v", label, rerr))
		} else if info, merr := z8.VerifyNKNProbe(raw); merr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid: %v", label, merr))
		} else {
			rep.NKNProbeOK = true
			rep.NKNProbeDesc = fmt.Sprintf("VALID NKNM v%d (%dB payload, load=%s, crc32=%s)",
				info.Header.Version, info.Header.PayloadSize, info.Header.LoadVAHex, info.ComputedCRC32Hex)
		}
	}
	if fullP, label, ok := resolveNKNBin(z8.NKNAcmFileName); ok {
		rep.HasNKNAcm = true
		raw, rerr := os.ReadFile(fullP)
		if rerr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("read %s failed: %v", label, rerr))
		} else if info, merr := z8.VerifyNKNAcm(raw); merr != nil {
			rep.Issues = append(rep.Issues, fmt.Sprintf("%s invalid: %v", label, merr))
		} else {
			rep.NKNAcmOK = true
			rep.NKNAcmDesc = fmt.Sprintf("VALID NKNM v%d (%dB payload, load=%s, crc32=%s)",
				info.Header.Version, info.Header.PayloadSize, info.Header.LoadVAHex, info.ComputedCRC32Hex)
		}
	}

	// Warn if official .bin is staged for nknboot on-camera unpack without key.json.
	if len(rep.OfficialPkgs) > 0 && !rep.HasFWKey {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("official Nikon package(s) detected (%s) without key.json — add key.json to card root for nknboot direct unpack", strings.Join(rep.OfficialPkgs, ", ")))
	}

	// Warn if trailing spaces exist in the volume directory name (macOS camera-formatted card gotcha).
	base := filepath.Base(strings.TrimRight(resolved, "/\\"))
	if strings.HasSuffix(base, " ") {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("volume directory name %q has trailing spaces (resolved automatically)", base))
	}

	return rep, nil
}

func isReservedCardBin(up string) bool {
	for _, pfx := range []string{"SAPPLED", "PARK", "NKNMOD", "NKNPROBE", "NKNACM", "NKNKEY", "EG_STOCK", "ML_STUB", "NOR_", "NAND_"} {
		if strings.HasPrefix(up, pfx) {
			return true
		}
	}
	return false
}

func isLegacyNikonPkgBytes(buf []byte) bool {
	if len(buf) < 0x40 {
		return false
	}
	for i := 0x20; i < 0x40; i++ {
		if buf[i] != ' ' {
			return false
		}
	}
	return true
}

func isLegacyNikonPkgFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [0x40]byte
	n, err := f.Read(hdr[:])
	if err != nil || n < 0x40 {
		return false
	}
	return isLegacyNikonPkgBytes(hdr[:n])
}

func parseSimpleKV(text, key string) string {
	want := strings.ToUpper(key)
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		if strings.ToUpper(strings.TrimSpace(line[:eq])) == want {
			return strings.TrimSpace(line[eq+1:])
		}
	}
	return ""
}

func verifyNKNModBytes(raw []byte) (string, error) {
	info, err := z8.VerifyNKNMod(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("VALID NKNM v%d (%dB payload, load=%s, entry=%s, crc32=%s; default auto-boot, hold MENU or pull card for stock)",
		info.Header.Version, info.Header.PayloadSize, info.Header.LoadVAHex, info.Header.EntryVAHex, info.ComputedCRC32Hex), nil
}
