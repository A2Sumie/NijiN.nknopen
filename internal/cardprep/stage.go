// Package cardprep stages SAPPLED*.BIN boot files (parking conflicting boot
// files safely) and prepares NKNREC.TXT + EG_STOCK.BIN for zero-USB offline
// card-only recovery.
package cardprep

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"nknopen/internal/sappimg"
	"nknopen/internal/z8"
)

// Staging and offline recovery manifest constants.
const (
	DefaultBootFilename   = "SAPPLED.BIN"
	MaxBootFilenameASCII  = 60
	OfflineManifestName   = "NKNREC.TXT"
	OfflineEGImageName    = "EG_STOCK.BIN"
	OfflineStubImageName = "ML_STUB.BIN"
	OfflineStubDescName  = "ML_STUB.TXT"
	BackupTriggerName     = "NKNBKP.TXT"
	MaxRecoveryManifestSz = 1024
)

// Sentinel errors for staging and manifest parsing.
var (
	ErrNotDirectory  = errors.New("cardprep: mount root is not a directory")
	ErrBadManifest   = errors.New("cardprep: invalid NKNREC.TXT recovery manifest")
	ErrEmptyPayload  = errors.New("cardprep: payload file is empty")
)

// ParkedFile records a pre-existing SAPPLED*.BIN file that was safely renamed
// instead of deleted.
type ParkedFile struct {
	From string
	To   string
}

// StageResult reports the result of StageBootFile.
type StageResult struct {
	DestName     string
	DestPath     string
	BytesWritten int64
	Parked       []ParkedFile
}

// OfflineRecoveryResult reports the result of StageOfflineRecovery.
type OfflineRecoveryResult struct {
	Model        string
	ImagePath    string
	ManifestPath string
	RawSize      int
	PayloadSize  int
	HasCRC16     bool
	SHA256Hex    string
}

// BackupTriggerOptions configures an offline NKNBKP.TXT zero-USB auto-backup file.
type BackupTriggerOptions struct {
	Model      string // EXPEED 7 model code or "ANY" (default "ANY"; audit-only on firmware)
	Scope      string // NAND | NAND_PHYS | NAND_LOGICAL | NOR | ALL (default "NAND")
	NORBytes   uint32 // optional cap (0 = auto-probed capacity)
	NANDPages  uint32 // optional cap (0 = all detected physical pages)
	NANDCopies int    // 1..8 physical NAND dump passes per boot (default 1)
	AutoRename bool   // false (default, MULTI=1) keeps NKNBKP.TXT intact; true sets ONCE=1 / AUTO_RENAME=1
}

// BackupTriggerResult reports the staged NKNBKP.TXT path and normalized parameters.
type BackupTriggerResult struct {
	ManifestPath string
	Model        string
	Scope        string
	NANDCopies   int
	AutoRename   bool
}

// NormalizeBackupScope validates and canonicalizes a NKNBKP.TXT SCOPE value.
func NormalizeBackupScope(scope string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(scope)) {
	case "", "NAND":
		return "NAND", nil
	case "NAND_PHYS", "NAND-PHYS", "PHYS":
		return "NAND_PHYS", nil
	case "NAND_LOGICAL", "NAND-LOGICAL", "NAND_LOG", "NAND-LOG", "LOGICAL":
		return "NAND_LOGICAL", nil
	case "NOR":
		return "NOR", nil
	case "ALL":
		return "ALL", nil
	default:
		return "", fmt.Errorf("%w: unsupported backup SCOPE %q (expected NAND, NAND_PHYS, NAND_LOGICAL, NOR, or ALL)", ErrBadManifest, scope)
	}
}

// StageOfflineBackupTrigger writes NKNBKP.TXT to mountRoot so nknboot
// autonomously dumps NAND (and/or NOR) onto the FAT32/exFAT card into
// numbered non-overwriting 0:/NKNDUMP/DUMPxxxx/ folders with zero USB cable required.
func StageOfflineBackupTrigger(mountRoot string, opts BackupTriggerOptions) (BackupTriggerResult, error) {
	resolvedRoot, err := resolveMountRoot(mountRoot)
	if err != nil {
		return BackupTriggerResult{}, err
	}
	normScope, err := NormalizeBackupScope(opts.Scope)
	if err != nil {
		return BackupTriggerResult{}, err
	}
	model := strings.TrimSpace(opts.Model)
	if model == "" || strings.EqualFold(model, "AUTO") || strings.EqualFold(model, "ANY") {
		model = "ANY"
	} else if m, ok := sappimg.ModelByName(model); ok {
		model = m.Name
	} else {
		model = strings.ToUpper(model)
	}

	copies := opts.NANDCopies
	if copies <= 0 {
		copies = 1
	}
	if copies > 8 {
		return BackupTriggerResult{}, fmt.Errorf("%w: NAND_COPIES %d out of range (1..8)", ErrBadManifest, copies)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "NKNBKP=1\nMODEL=%s\nSCOPE=%s\nNAND_COPIES=%d\n", model, normScope, copies)
	if opts.AutoRename {
		b.WriteString("ONCE=1\nAUTO_RENAME=1\n")
	} else {
		b.WriteString("MULTI=1\nAUTO_RENAME=0\n")
	}
	if opts.NORBytes > 0 {
		fmt.Fprintf(&b, "NOR_BYTES=%d\n", opts.NORBytes)
	}
	if opts.NANDPages > 0 {
		fmt.Fprintf(&b, "NAND_PAGES=%d\n", opts.NANDPages)
	}

	dstPath := filepath.Join(resolvedRoot, BackupTriggerName)
	if err := writeFileSync(dstPath, []byte(b.String())); err != nil {
		return BackupTriggerResult{}, fmt.Errorf("cardprep: write %s: %w", dstPath, err)
	}
	return BackupTriggerResult{
		ManifestPath: dstPath,
		Model:        model,
		Scope:        normScope,
		NANDCopies:   copies,
		AutoRename:   opts.AutoRename,
	}, nil
}

// RecoveryManifest represents a parsed NKNREC.TXT offline recovery descriptor.
type RecoveryManifest struct {
	Version int
	Model   string
	Action  string
	Image   string
	SHA256  string
}

// IsValidSAPPBootName checks Nikon BootFW's boot filename rule:
// matches SAPPLED*.BIN (case-insensitive) and <= 60 printable ASCII bytes.
func IsValidSAPPBootName(name string) bool {
	if len(name) == 0 || len(name) > MaxBootFilenameASCII {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] > 0x7E || name[i] == '/' || name[i] == '\\' {
			return false
		}
	}
	up := strings.ToUpper(name)
	return strings.HasPrefix(up, "SAPPLED") && strings.HasSuffix(up, ".BIN")
}

// StageBootFile copies srcPayloadPath into mountRoot as SAPPLED.BIN (or
// preserves its basename if it already matches SAPPLED*.BIN <= 60 ASCII chars)
// and safely parks any other SAPPLED*.BIN files in mountRoot to PARK.BIN,
// PARK1.BIN, PARK2.BIN, ... without ever deleting user files.
func StageBootFile(mountRoot, srcPayloadPath string) (StageResult, error) {
	srcData, err := os.ReadFile(srcPayloadPath)
	if err != nil {
		return StageResult{}, fmt.Errorf("cardprep: read payload %s: %w", srcPayloadPath, err)
	}
	return stageBootInternal(mountRoot, filepath.Base(srcPayloadPath), srcPayloadPath, srcData)
}

// StageBootBytes writes an in-memory SAPP payload (such as a bundled model
// image) into mountRoot as SAPPLED.BIN while parking any conflicting SAPPLED*.BIN.
func StageBootBytes(mountRoot, destHint string, srcData []byte) (StageResult, error) {
	return stageBootInternal(mountRoot, destHint, "", srcData)
}

// resolveMountRoot verifies mountRoot exists as a directory. If an exact stat
// fails with ENOENT, it checks the parent directory for a unique directory whose
// name matches after stripping trailing ASCII spaces (common on camera-formatted
// FAT32/exFAT labels such as "/Volumes/NIKON Z 8  ").
func resolveMountRoot(mountRoot string) (string, error) {
	fi, err := os.Stat(mountRoot)
	if err == nil {
		if !fi.IsDir() {
			return "", fmt.Errorf("%w: %s", ErrNotDirectory, mountRoot)
		}
		return mountRoot, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}

	trimmedSep := strings.TrimRight(mountRoot, "/\\")
	if trimmedSep == "" {
		return "", err
	}
	parent := filepath.Dir(trimmedSep)
	base := filepath.Base(trimmedSep)
	want := strings.TrimRight(base, " ")
	if want == "" || parent == trimmedSep {
		return "", err
	}
	ents, rerr := os.ReadDir(parent)
	if rerr != nil {
		return "", err
	}
	var exactMatches []string
	var foldMatches []string
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		candTrim := strings.TrimRight(ent.Name(), " ")
		if candTrim == want {
			exactMatches = append(exactMatches, ent.Name())
		} else if strings.EqualFold(candTrim, want) {
			foldMatches = append(foldMatches, ent.Name())
		}
	}
	if len(exactMatches) == 1 {
		return filepath.Join(parent, exactMatches[0]), nil
	}
	if len(exactMatches) == 0 && len(foldMatches) == 1 {
		return filepath.Join(parent, foldMatches[0]), nil
	}
	return "", err
}

func stageBootInternal(mountRoot, destHint, srcPayloadPath string, srcData []byte) (StageResult, error) {
	resolvedRoot, err := resolveMountRoot(mountRoot)
	if err != nil {
		return StageResult{}, err
	}
	mountRoot = resolvedRoot
	if len(srcData) == 0 {
		return StageResult{}, ErrEmptyPayload
	}

	destName := DefaultBootFilename
	if IsValidSAPPBootName(destHint) {
		destName = destHint
	}
	destPath := filepath.Join(mountRoot, destName)

	var srcAbs string
	if srcPayloadPath != "" {
		srcAbs, _ = filepath.Abs(srcPayloadPath)
	}
	destAbs, _ := filepath.Abs(destPath)
	sameFile := srcAbs != "" && strings.EqualFold(srcAbs, destAbs)

	entries, err := os.ReadDir(mountRoot)
	if err != nil {
		return StageResult{}, err
	}

	// Track existing names case-insensitively (FAT32/exFAT/APFS safety).
	usedNames := make(map[string]bool, len(entries)+4)
	var toPark []string
	for _, ent := range entries {
		name := ent.Name()
		usedNames[strings.ToUpper(name)] = true
		if ent.IsDir() {
			continue
		}
		if IsValidSAPPBootName(name) {
			entAbs, _ := filepath.Abs(filepath.Join(mountRoot, name))
			if sameFile && strings.EqualFold(entAbs, srcAbs) {
				continue
			}
			toPark = append(toPark, name)
		}
	}
	sort.Strings(toPark)

	var parked []ParkedFile
	for _, oldName := range toPark {
		parkName := nextParkName(usedNames)
		usedNames[strings.ToUpper(parkName)] = true
		if err := os.Rename(filepath.Join(mountRoot, oldName), filepath.Join(mountRoot, parkName)); err != nil {
			return StageResult{}, fmt.Errorf("cardprep: park %s -> %s: %w", oldName, parkName, err)
		}
		parked = append(parked, ParkedFile{From: oldName, To: parkName})
	}

	if !sameFile {
		if err := writeFileSync(destPath, srcData); err != nil {
			return StageResult{}, fmt.Errorf("cardprep: write %s: %w", destPath, err)
		}
	}

	return StageResult{
		DestName:     destName,
		DestPath:     destPath,
		BytesWritten: int64(len(srcData)),
		Parked:       parked,
	}, nil
}

func nextParkName(usedUpper map[string]bool) string {
	if !usedUpper["PARK.BIN"] {
		return "PARK.BIN"
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("PARK%d.BIN", i)
		if !usedUpper[strings.ToUpper(cand)] {
			return cand
		}
	}
}

// StageOfflineRecovery validates egImagePath against model via sappimg.ValidateEG,
// copies it into mountRoot as EG_STOCK.BIN, computes its SHA-256, and writes the
// NKNREC.TXT opt-in manifest enabling zero-USB card-only unbrick.
func StageOfflineRecovery(mountRoot, model, egImagePath string) (OfflineRecoveryResult, error) {
	egData, err := os.ReadFile(egImagePath)
	if err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: read EG image %s: %w", egImagePath, err)
	}
	return StageOfflineRecoveryBytes(mountRoot, model, egData)
}

// StageOfflineRecoveryBytes validates raw unpacked EG firmware bytes against
// model, writes EG_STOCK.BIN and NKNREC.TXT into mountRoot, and returns the
// verified SHA-256 manifest result.
func StageOfflineRecoveryBytes(mountRoot, model string, egData []byte) (OfflineRecoveryResult, error) {
	resolvedRoot, err := resolveMountRoot(mountRoot)
	if err != nil {
		return OfflineRecoveryResult{}, err
	}
	mountRoot = resolvedRoot

	m, ok := sappimg.ModelByName(model)
	if !ok {
		return OfflineRecoveryResult{}, fmt.Errorf("%w: %q", sappimg.ErrUnknownModel, model)
	}

	info, err := sappimg.ValidateEG(m.Name, egData)
	if err != nil {
		return OfflineRecoveryResult{}, err
	}

	dstImage := filepath.Join(mountRoot, OfflineEGImageName)
	if err := writeFileSync(dstImage, egData); err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: write %s: %w", dstImage, err)
	}

	sum := sha256.Sum256(egData)
	shaHex := hex.EncodeToString(sum[:])

	manifest := fmt.Sprintf(
		"NKNREC=1\nMODEL=%s\nACTION=FLASH_EG\nIMAGE=%s\nSHA256=%s\n",
		m.Name, OfflineEGImageName, shaHex,
	)
	if len(manifest) > MaxRecoveryManifestSz {
		return OfflineRecoveryResult{}, fmt.Errorf("%w: manifest exceeds %d bytes", ErrBadManifest, MaxRecoveryManifestSz)
	}

	dstManifest := filepath.Join(mountRoot, OfflineManifestName)
	if err := writeFileSync(dstManifest, []byte(manifest)); err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: write %s: %w", dstManifest, err)
	}

	return OfflineRecoveryResult{
		Model:        m.Name,
		ImagePath:    dstImage,
		ManifestPath: dstManifest,
		RawSize:      info.RawSize,
		PayloadSize:  info.PayloadSize,
		HasCRC16:     info.HasCRC16,
		SHA256Hex:    shaHex,
	}, nil
}

// FormatZ8StubDescriptor builds the companion ML_STUB.TXT compatibility
// descriptor matching Z 8 Ver.03.12.00 Cave #0 / 0x00D6AFB8 layout so SAPP
// verifies camera model, live firmware version, surrounding guard opcodes,
// and exact ML_STUB.BIN size + CRC-32 before allowing any flash patch.
func FormatZ8StubDescriptor(stubData []byte) string {
	crc := crc32.ChecksumIEEE(stubData)
	return fmt.Sprintf(
		"NKNSTUB=1\nMODEL=Z8\nFW_VER=Ver.03.12.00\nSTUB_FILE=%s\nSTUB_SIZE=%d\nSTUB_CRC32=0x%08x\n"+
			"CAVE_OFF=0x00196000\nCANARY_OFF=0x001C0000\nHOOK_OFF=0x00D6AFB8\n"+
			"HOOK_STOCK=0x97D06B72\nHOOK_PATCH=0x97D0AC12\nGUARD_PREV=0x941066CC\nGUARD_NEXT=0xA9417BF3\n",
		OfflineStubImageName, len(stubData), crc,
	)
}

// StageOfflineStubInstall stages ml_stub.bin (<= 4096 B) as ML_STUB.BIN +
// ML_STUB.TXT and writes NKNREC.TXT with ACTION=INSTALL_STUB.
func StageOfflineStubInstall(mountRoot string, stubData []byte) (OfflineRecoveryResult, error) {
	resolvedRoot, err := resolveMountRoot(mountRoot)
	if err != nil {
		return OfflineRecoveryResult{}, err
	}
	if len(stubData) < 4 || len(stubData) > 4096 || len(stubData)%4 != 0 {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: invalid ml_stub size %d (want 4..4096, 4B aligned)", len(stubData))
	}
	dstStub := filepath.Join(resolvedRoot, OfflineStubImageName)
	if err := writeFileSync(dstStub, stubData); err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: write %s: %w", dstStub, err)
	}
	dstDesc := filepath.Join(resolvedRoot, OfflineStubDescName)
	if err := writeFileSync(dstDesc, []byte(FormatZ8StubDescriptor(stubData))); err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: write %s: %w", dstDesc, err)
	}
	sum := sha256.Sum256(stubData)
	shaHex := hex.EncodeToString(sum[:])
	manifest := fmt.Sprintf("NKNREC=1\nMODEL=Z8\nACTION=INSTALL_STUB\nIMAGE=%s\nSHA256=%s\n",
		OfflineStubImageName, shaHex)
	dstManifest := filepath.Join(resolvedRoot, OfflineManifestName)
	if err := writeFileSync(dstManifest, []byte(manifest)); err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: write %s: %w", dstManifest, err)
	}
	return OfflineRecoveryResult{
		Model:        "Z8",
		ImagePath:    dstStub,
		ManifestPath: dstManifest,
		RawSize:      len(stubData),
		PayloadSize:  len(stubData),
		SHA256Hex:    shaHex,
	}, nil
}

// StageOfflineStubUninstall writes NKNREC.TXT with ACTION=UNINSTALL_STUB for
// zero-USB 8 KiB surgical Z 8 uninstall (restores 0xD6AFB8 and zeroes Cave #0).
func StageOfflineStubUninstall(mountRoot string) (OfflineRecoveryResult, error) {
	resolvedRoot, err := resolveMountRoot(mountRoot)
	if err != nil {
		return OfflineRecoveryResult{}, err
	}
	manifest := "NKNREC=1\nMODEL=Z8\nACTION=UNINSTALL_STUB\n"
	dstManifest := filepath.Join(resolvedRoot, OfflineManifestName)
	if err := writeFileSync(dstManifest, []byte(manifest)); err != nil {
		return OfflineRecoveryResult{}, fmt.Errorf("cardprep: write %s: %w", dstManifest, err)
	}
	return OfflineRecoveryResult{
		Model:        "Z8",
		ManifestPath: dstManifest,
	}, nil
}

// TouchKitOptions configures staging a memory card for the Z 8 Rear-LCD
// Touchscreen Recovery UI (Backup+Patch / Uninstall / Backup Only / Firmware
// .BIN Restore / Advanced Restore NOR/NAND) without headless auto-triggers.
type TouchKitOptions struct {
	SAPPData          []byte // Required SAPPLED.BIN payload bytes
	StubData          []byte // Optional ML_STUB.BIN bytes (4..4096B, 4B aligned)
	ModData           []byte // Optional NKNMOD.BIN bytes ("NKNM" v1 + CRC-32)
	ClearAutoTriggers bool   // Park existing NKNBKP.TXT / NKNREC.TXT so Touch UI opens interactively
}

// TouchKitResult reports staged files and parked auto-triggers for Touch UI boot.
type TouchKitResult struct {
	MountRoot      string
	SAPPPath       string
	SAPPBytes      int64
	StubPath       string
	StubBytes      int
	ModPath        string
	ModBytes       int
	ParkedBoot     []ParkedFile
	ParkedTriggers []ParkedFile
}

// StageTouchKit prepares a mounted card root for interactive on-camera SAPP
// Rear-LCD Touch Recovery (SAPPLED.BIN + optional ML_STUB.BIN + optional NKNMOD.BIN),
// optionally parking headless NKNBKP.TXT / NKNREC.TXT triggers so boot lands on the UI.
func StageTouchKit(mountRoot string, opts TouchKitOptions) (TouchKitResult, error) {
	resolvedRoot, err := resolveMountRoot(mountRoot)
	if err != nil {
		return TouchKitResult{}, err
	}
	if len(opts.SAPPData) == 0 {
		return TouchKitResult{}, ErrEmptyPayload
	}
	if len(opts.StubData) > 0 {
		if len(opts.StubData) < 4 || len(opts.StubData) > 4096 || len(opts.StubData)%4 != 0 {
			return TouchKitResult{}, fmt.Errorf("cardprep: invalid ml_stub size %d (want 4..4096, 4B aligned)", len(opts.StubData))
		}
	}
	if len(opts.ModData) > 0 {
		if _, merr := z8.VerifyNKNMod(opts.ModData); merr != nil {
			return TouchKitResult{}, fmt.Errorf("cardprep: invalid NKNMOD.BIN: %w", merr)
		}
	}

	stageRes, err := StageBootBytes(resolvedRoot, DefaultBootFilename, opts.SAPPData)
	if err != nil {
		return TouchKitResult{}, err
	}
	out := TouchKitResult{
		MountRoot:  resolvedRoot,
		SAPPPath:   stageRes.DestPath,
		SAPPBytes:  stageRes.BytesWritten,
		ParkedBoot: stageRes.Parked,
	}

	if len(opts.StubData) > 0 {
		dstStub := filepath.Join(resolvedRoot, OfflineStubImageName)
		if err := writeFileSync(dstStub, opts.StubData); err != nil {
			return TouchKitResult{}, fmt.Errorf("cardprep: write %s: %w", dstStub, err)
		}
		dstDesc := filepath.Join(resolvedRoot, OfflineStubDescName)
		if err := writeFileSync(dstDesc, []byte(FormatZ8StubDescriptor(opts.StubData))); err != nil {
			return TouchKitResult{}, fmt.Errorf("cardprep: write %s: %w", dstDesc, err)
		}
		out.StubPath = dstStub
		out.StubBytes = len(opts.StubData)
	}

	if len(opts.ModData) > 0 {
		modDir := filepath.Join(resolvedRoot, z8.CardParentDir)
		if err := os.MkdirAll(modDir, 0o755); err != nil {
			return TouchKitResult{}, fmt.Errorf("cardprep: mkdir %s: %w", modDir, err)
		}
		dstMod := filepath.Join(modDir, "NKNMOD.BIN")
		if err := writeFileSync(dstMod, opts.ModData); err != nil {
			return TouchKitResult{}, fmt.Errorf("cardprep: write %s: %w", dstMod, err)
		}
		out.ModPath = dstMod
		out.ModBytes = len(opts.ModData)
	}

	if opts.ClearAutoTriggers {
		entries, rerr := os.ReadDir(resolvedRoot)
		if rerr == nil {
			usedUpper := make(map[string]bool, len(entries)+4)
			for _, ent := range entries {
				usedUpper[strings.ToUpper(ent.Name())] = true
			}
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				up := strings.ToUpper(ent.Name())
				if up != BackupTriggerName && up != OfflineManifestName {
					continue
				}
				stem := strings.TrimSuffix(up, ".TXT")
				parkName := stem + ".PRK"
				for idx := 1; usedUpper[strings.ToUpper(parkName)]; idx++ {
					parkName = fmt.Sprintf("%s%d.PRK", stem, idx)
				}
				usedUpper[strings.ToUpper(parkName)] = true
				if rerr2 := os.Rename(filepath.Join(resolvedRoot, ent.Name()), filepath.Join(resolvedRoot, parkName)); rerr2 == nil {
					out.ParkedTriggers = append(out.ParkedTriggers, ParkedFile{From: ent.Name(), To: parkName})
				}
			}
		}
	}

	return out, nil
}

// ParseRecoveryManifest strictly parses an NKNREC.TXT offline recovery manifest.
func ParseRecoveryManifest(data []byte) (RecoveryManifest, error) {
	if len(data) == 0 || len(data) > MaxRecoveryManifestSz {
		return RecoveryManifest{}, fmt.Errorf("%w: size %d out of range [1..%d]", ErrBadManifest, len(data), MaxRecoveryManifestSz)
	}
	kv := make(map[string]string, 8)
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return RecoveryManifest{}, fmt.Errorf("%w: malformed line %q", ErrBadManifest, line)
		}
		k := strings.ToUpper(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		kv[k] = v
	}

	if kv["NKNREC"] != "1" {
		return RecoveryManifest{}, fmt.Errorf("%w: missing or unsupported NKNREC=%q", ErrBadManifest, kv["NKNREC"])
	}
	if kv["MODEL"] == "" {
		return RecoveryManifest{}, fmt.Errorf("%w: missing MODEL", ErrBadManifest)
	}
	act := strings.ToUpper(kv["ACTION"])
	if act != "FLASH_EG" && act != "FLASH_PKG" && act != "INSTALL_STUB" && act != "UNINSTALL_STUB" {
		return RecoveryManifest{}, fmt.Errorf("%w: unsupported ACTION=%q (must be FLASH_EG, FLASH_PKG, INSTALL_STUB, or UNINSTALL_STUB)", ErrBadManifest, kv["ACTION"])
	}
	imgName := kv["IMAGE"]
	if act == "FLASH_PKG" {
		if imgName != "" && strings.ContainsAny(imgName, "/\\") {
			return RecoveryManifest{}, fmt.Errorf("%w: invalid IMAGE=%q", ErrBadManifest, imgName)
		}
		if imgName == "" {
			imgName = "AUTO"
		}
	} else if act == "UNINSTALL_STUB" {
		imgName = ""
	} else {
		if imgName == "" || strings.ContainsAny(imgName, "/\\") {
			return RecoveryManifest{}, fmt.Errorf("%w: invalid IMAGE=%q", ErrBadManifest, imgName)
		}
	}
	sha := strings.ToLower(kv["SHA256"])
	if act == "FLASH_EG" || act == "INSTALL_STUB" || sha != "" {
		if len(sha) != 64 {
			return RecoveryManifest{}, fmt.Errorf("%w: SHA256 length %d != 64", ErrBadManifest, len(sha))
		}
		for i := 0; i < len(sha); i++ {
			c := sha[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return RecoveryManifest{}, fmt.Errorf("%w: SHA256 must be hex", ErrBadManifest)
			}
		}
	}

	return RecoveryManifest{
		Version: 1,
		Model:   kv["MODEL"],
		Action:  act,
		Image:   imgName,
		SHA256:  sha,
	}, nil
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
