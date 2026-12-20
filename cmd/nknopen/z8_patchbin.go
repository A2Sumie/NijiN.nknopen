// SPDX-License-Identifier: Apache-2.0
// Offline clean-room Nikon Z 8 v3.12 official .bin ml_stub patcher, deep
// inspector, stock reverter, and exact diff-accounting verifier CLI:
//
//	nknopen z8 inspect-bin --in Z_8_0312.bin [--manifest dist/nknmod/ml_stub.txt] [--json]
//	nknopen z8 patch-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0313.bin --version 03.13
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nknopen/internal/fwunpack"
	"nknopen/internal/z8"
)

func printZ8PatchBinUsage() {
	fmt.Print(`nknopen z8 patch-bin -- Zero-key offline Nikon Z 8 v3.12 .bin ml_stub patcher & verifier

Applies ONLY the surgical Cave #0 ml_stub (0x36000..+0x1000) and single hook
branch (0xC0AFB8: 0x97D06B72 -> 0x97D0AC12) to the user's own official
Z_8_0312.bin, updating optional version fields and repacking CRCs + outer SHA-1.
Both XOR tables and the 8-byte outer SHA-1 auth suffix are recovered on demand
in memory from your input Z_8_0312.bin (zero embedded keys or Nikon bytes).

Usage:
  Patch official Z_8_0312.bin for standard camera menu install:
    nknopen z8 patch-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0313.bin --version 03.13
    nknopen z8 patch-bin --in Z_8_0312.bin --manifest dist/nknmod/ml_stub.txt --out Z_8_0313.bin --version 03.13

  Patch keeping version 03.12 (for upgrading from < 03.12 or SAPP flash):
    nknopen z8 patch-bin --in Z_8_0312.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0312_ml.bin --keep-version [--tag m0]

  Upgrade Cave #0 stub inside an already-patched .bin:
    nknopen z8 patch-bin --in Z_8_0313.bin --stub dist/nknmod/ml_stub.bin --out Z_8_0314.bin --version 03.14 --upgrade

  Revert back to 100% stock Z 8 v3.12 code via standard camera menu:
    nknopen z8 patch-bin --in Z_8_0312.bin --revert --out Z_8_0314_stock.bin --version 03.14 --tag s0
    nknopen z8 patch-bin --in Z_8_0313.bin --revert --out Z_8_0312_restored.bin

  Check an input package without writing:
    nknopen z8 patch-bin --in Z_8_0312.bin [--stub dist/nknmod/ml_stub.bin] [--manifest dist/nknmod/ml_stub.txt] --check

  Independently verify a patched package (with full diff accounting against stock):
    nknopen z8 patch-bin --in Z_8_0312.bin --verify Z_8_0313.bin [--stub dist/nknmod/ml_stub.bin] [--manifest dist/nknmod/ml_stub.txt]

Flags:
  --in PATH           Input official Z_8_0312.bin (or baseline for --verify)
  --stub PATH         Compiled ml_stub.bin (<= 4096 B, 4-byte aligned; optional if --manifest resolves sibling)
  --manifest PATH     Optional ml_stub.txt manifest (validates MODEL/FW_VER/STUB_SIZE/STUB_CRC32/guards; auto-loads sibling ml_stub.bin)
  --out PATH          Output repacked .bin file (atomic write)
  --version NN.NN     Output public version >= 03.12 (e.g. 03.13)
  --tag TT            2-char build tag <a-z><0-9> (default: m0 for patch, s0 for revert --version)
  --keep-version      Keep input version (and input tag unless --tag is also set)
  --upgrade           Allow replacing Cave #0 stub on an already-hooked .bin
  --revert            Restore stock hook 0x97D06B72 and 4096 zero bytes at Cave #0
  --check             Decrypt, authenticate, and inspect --in without writing output
  --verify PATH       Independently verify PATH (pass --in for 4/4 module & exact EG diff check)
  --key PATH          Optional external key.json override (not required by default)
  --auth-hex HEX      Optional explicit 8-byte hex auth_append (never printed)
  --auth-config PATH  Optional JSON config containing {"auth_append": "<16-hex>"}
  --volatile-url URL  Remote key-repo base URL (default: A2Sumie/NijiN.nknvolatile; env: NKNOPEN_VOLATILE_URL)
  --offline           Disable remote volatile key/auth HTTPS fetches (env: NKNOPEN_OFFLINE=1; local cache + BYOK only)
  --save-auth         Save verified auth_append to ~/.config/nknopen/z8_auth.json (mode 0600)
  --json              Emit machine-readable JSON report (never includes secrets)
`)
}

func printZ8InspectBinUsage() {
	fmt.Print(`nknopen z8 inspect-bin -- Zero-key offline Nikon Z 8 v3.12 firmware .bin deep inspector

Decrypts, authenticates outer SHA-1, verifies all 5 internal module CRCs and
strict SHA-256 whitelist digests, checks EG canonical SHA-256, guard words
(0x40D6AFB4 / 0x40D6AFBC), untouched 4 KiB canary page (0x401C0000), Cave #0
contents / CRC-32 / ARMv8 FEAT_CRC32 opcodes, and optional ml_stub.txt manifest.

Usage:
  nknopen z8 inspect-bin --in Z_8_0312.bin [--stub dist/nknmod/ml_stub.bin] [--manifest dist/nknmod/ml_stub.txt] [--json]
  nknopen z8 inspect-bin Z_8_0312.bin [--json]

Flags:
  --in PATH           Input Nikon Z 8 v3.12 official or patched .bin (or pass as positional arg)
  --stub PATH         Optional ml_stub.bin to compare against Cave #0
  --manifest PATH     Optional ml_stub.txt manifest to validate stub & target constants
  --key PATH          Optional external key.json override
  --auth-hex HEX      Optional explicit 8-byte hex auth_append (never printed)
  --auth-config PATH  Optional JSON config containing {"auth_append": "<16-hex>"}
  --volatile-url URL  Remote key-repo base URL (default: A2Sumie/NijiN.nknvolatile; env: NKNOPEN_VOLATILE_URL)
  --offline           Disable remote volatile key/auth HTTPS fetches (env: NKNOPEN_OFFLINE=1; local cache + BYOK only)
  --save-auth         Save verified auth_append to ~/.config/nknopen/z8_auth.json (mode 0600)
  --json              Emit structured JSON report (schema: nknopen.z8.inspect_bin.v1)
`)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".nknopen_patchbin.*.tmp")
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
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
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

func loadStubAndManifest(stubPath, manifestPath string, resolveStubIfMissing bool) ([]byte, *z8.StubManifest, error) {
	var stubBytes []byte
	var manifest *z8.StubManifest

	sp := strings.TrimSpace(stubPath)
	mp := strings.TrimSpace(manifestPath)

	if mp != "" {
		var err error
		manifest, err = z8.LoadStubManifest(mp)
		if err != nil {
			return nil, nil, err
		}
	}
	if sp != "" {
		var err error
		stubBytes, err = os.ReadFile(sp)
		if err != nil {
			return nil, nil, fmt.Errorf("read --stub %s: %w", sp, err)
		}
		if manifest != nil {
			if err := z8.ValidateStubManifest(manifest, stubBytes); err != nil {
				return nil, nil, err
			}
		}
	} else if manifest != nil && resolveStubIfMissing {
		_, b, err := z8.ResolveStubFromManifest(mp, manifest)
		if err != nil {
			return nil, nil, err
		}
		stubBytes = b
	}
	return stubBytes, manifest, nil
}

func cmdZ8InspectBin(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8InspectBinUsage()
		return 0
	}

	fs := flag.NewFlagSet("z8-inspect-bin", flag.ContinueOnError)
	fs.Usage = printZ8InspectBinUsage
	inPath := fs.String("in", "", "input official or patched Z_8_0312.bin")
	stubPath := fs.String("stub", "", "optional compiled ml_stub.bin to compare against Cave #0")
	manifestPath := fs.String("manifest", "", "optional ml_stub.txt manifest to validate")
	keyPath := fs.String("key", "", "optional external key.json override")
	authHex := fs.String("auth-hex", "", "optional explicit 8-byte hex auth_append")
	authConfig := fs.String("auth-config", "", "optional JSON config path containing auth_append")
	volatileURL := fs.String("volatile-url", "", "optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
	offline := fs.Bool("offline", false, "disable remote volatile key/auth fetches (env: NKNOPEN_OFFLINE=1)")
	saveAuth := fs.Bool("save-auth", false, "cache verified auth_append to ~/.config/nknopen/z8_auth.json (mode 0600)")
	asJSON := fs.Bool("json", false, "output structured JSON report")

	reordered := reorderModArgs(args, map[string]bool{
		"in": true, "stub": true, "manifest": true, "key": true, "auth-hex": true, "auth-config": true, "volatile-url": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	target := strings.TrimSpace(*inPath)
	if fs.NArg() > 1 {
		fmt.Fprintf(os.Stderr, "unexpected positional argument(s): %v\n", fs.Args())
		return 2
	}
	if fs.NArg() == 1 {
		if target != "" {
			fmt.Fprintln(os.Stderr, "specify either --in PATH or a single positional PATH, not both")
			return 2
		}
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "--in PATH (or positional PATH) is required")
		return 2
	}

	stubBytes, manifest, err := loadStubAndManifest(*stubPath, *manifestPath, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 inspect-bin failed: %v\n", err)
		return 1
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 inspect-bin failed reading %s: %v\n", target, err)
		return 1
	}

	rep, err := z8.InspectZ8Bin(raw, z8.Z8InspectBinOptions{
		FirmwarePath: target,
		KeyPath:      *keyPath,
		Stub:         stubBytes,
		Manifest:     manifest,
		Auth: fwunpack.AuthOptions{
			AuthHex:    *authHex,
			AuthConfig: *authConfig,
			SaveAuth:   *saveAuth,
			Volatile: fwunpack.VolatileOptions{
				VolatileURL: *volatileURL,
				Offline:     *offline,
			},
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 inspect-bin failed: %v\n", err)
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	z8.PrintZ8BinInspectReport(os.Stdout, rep)
	return 0
}

func cmdZ8PatchBin(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printZ8PatchBinUsage()
		return 0
	}

	fs := flag.NewFlagSet("z8-patch-bin", flag.ContinueOnError)
	fs.Usage = printZ8PatchBinUsage
	inPath := fs.String("in", "", "input official Z_8_0312.bin (or baseline for --verify)")
	stubPath := fs.String("stub", "", "compiled ml_stub.bin (<= 4096 bytes, 4-byte aligned)")
	manifestPath := fs.String("manifest", "", "optional ml_stub.txt manifest (validates stub size/CRC-32 and auto-loads sibling stub)")
	outPath := fs.String("out", "", "output repacked .bin file")
	version := fs.String("version", "", "target public version NN.NN (>= 03.12, e.g. 03.13)")
	tag := fs.String("tag", "", "target 2-char build tag <a-z><0-9> (default m0 for patch, s0 for revert --version)")
	keepVersion := fs.Bool("keep-version", false, "preserve input firmware version (and tag unless --tag is set)")
	upgrade := fs.Bool("upgrade", false, "allow upgrading an already-hooked image")
	revert := fs.Bool("revert", false, "revert to stock hook 0x97D06B72 and zeroed Cave #0")
	checkOnly := fs.Bool("check", false, "verify and inspect input package without writing")
	verifyPath := fs.String("verify", "", "independently verify patched .bin (combine with --in for full diff accounting)")
	keyPath := fs.String("key", "", "optional external key.json override")
	authHex := fs.String("auth-hex", "", "optional explicit 8-byte hex auth_append")
	authConfig := fs.String("auth-config", "", "optional JSON config path containing auth_append")
	volatileURL := fs.String("volatile-url", "", "optional remote volatile key-repo base URL (env: NKNOPEN_VOLATILE_URL)")
	offline := fs.Bool("offline", false, "disable remote volatile key/auth fetches (env: NKNOPEN_OFFLINE=1)")
	saveAuth := fs.Bool("save-auth", false, "cache verified auth_append to ~/.config/nknopen/z8_auth.json (mode 0600)")
	asJSON := fs.Bool("json", false, "output structured JSON report")

	reordered := reorderModArgs(args, map[string]bool{
		"in": true, "stub": true, "manifest": true, "out": true, "version": true, "tag": true,
		"verify": true, "key": true, "auth-hex": true, "auth-config": true, "volatile-url": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "unexpected positional argument(s): %v\n", fs.Args())
		return 2
	}

	modeCount := 0
	if *checkOnly {
		modeCount++
	}
	if strings.TrimSpace(*verifyPath) != "" {
		modeCount++
	}
	if *revert {
		modeCount++
	}
	if modeCount > 1 {
		fmt.Fprintln(os.Stderr, "--check, --verify, and --revert are mutually exclusive")
		return 2
	}

	authOpts := fwunpack.AuthOptions{
		AuthHex:    *authHex,
		AuthConfig: *authConfig,
		SaveAuth:   *saveAuth,
		Volatile: fwunpack.VolatileOptions{
			VolatileURL: *volatileURL,
			Offline:     *offline,
		},
	}

	resolveStub := !*revert && !*checkOnly && strings.TrimSpace(*verifyPath) == ""
	stubBytes, manifest, err := loadStubAndManifest(*stubPath, *manifestPath, resolveStub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 patch-bin failed loading stub/manifest: %v\n", err)
		return 1
	}

	// Mode 1: --check
	if *checkOnly {
		if strings.TrimSpace(*inPath) == "" {
			fmt.Fprintln(os.Stderr, "--in is required with --check")
			return 2
		}
		raw, err := os.ReadFile(*inPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 patch-bin failed reading --in: %v\n", err)
			return 1
		}
		rep, err := fwunpack.CheckZ8V312(raw, stubBytes, *inPath, *keyPath, authOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 patch-bin check failed: %v\n", err)
			return 1
		}
		if *asJSON {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return 0
		}
		fmt.Printf("CHECK OK: %s (%d B)\n", *inPath, rep.PackageBytes)
		fmt.Printf("  XOR key      : %s\n", rep.KeySource)
		fmt.Printf("  Outer SHA-1  : verified (%s)\n", rep.AuthSource)
		if rep.AuthSavedTo != "" {
			fmt.Printf("  Auth cached  : %s (mode 0600)\n", rep.AuthSavedTo)
		}
		fmt.Printf("  Body & CRCs  : OK (%d modules: %s)\n", rep.ModuleCount, strings.Join(rep.Modules, ", "))
		fmt.Printf("  Whitelist    : PASS (4 untouched module SHA-256 + canonical EG SHA-256 %s)\n", rep.EG.CanonicalEGSHA256)
		fmt.Printf("  EG identity  : %s (public %s, dir %s)\n", rep.EG.RuntimeIdentity, rep.EG.PublicVersion, rep.EG.ModuleName)
		fmt.Printf("  EG state     : %s (hook %s, Cave #0 non-zero=%d B)\n", rep.EG.State, rep.EG.HookWordHex, rep.EG.Cave0NonZero)
		if manifest != nil {
			fmt.Printf("  Manifest     : OK (%s, size=%d B, crc32=%s)\n", manifest.StubFile, manifest.StubSize, manifest.StubCRCHex)
		}
		return 0
	}

	// Mode 2: --verify <patched.bin>
	if strings.TrimSpace(*verifyPath) != "" {
		patchedRaw, err := os.ReadFile(*verifyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 patch-bin failed reading --verify: %v\n", err)
			return 1
		}
		var baseRaw []byte
		if strings.TrimSpace(*inPath) != "" {
			baseRaw, err = os.ReadFile(*inPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "z8 patch-bin failed reading --in baseline: %v\n", err)
				return 1
			}
		}
		rep, err := z8.VerifyZ8Bin(patchedRaw, baseRaw, stubBytes, manifest, *verifyPath, *keyPath, authOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "z8 patch-bin verify failed: %v\n", err)
			return 1
		}
		if *asJSON {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return 0
		}
		fmt.Printf("VERIFY OK: %s (%d B)\n", *verifyPath, rep.PackageBytes)
		fmt.Printf("  XOR key      : %s\n", rep.KeySource)
		fmt.Printf("  Outer SHA-1  : verified (%s)\n", rep.AuthSource)
		if rep.AuthSavedTo != "" {
			fmt.Printf("  Auth cached  : %s (mode 0600)\n", rep.AuthSavedTo)
		}
		fmt.Printf("  Body & CRCs  : OK (all 5 module CRCs + body CRC-16 valid)\n")
		fmt.Printf("  Whitelist    : PASS (4 untouched module SHA-256 + canonical EG SHA-256 %s)\n", rep.EG.CanonicalEGSHA256)
		fmt.Printf("  EG identity  : %s (public %s, dir %s)\n", rep.EG.RuntimeIdentity, rep.EG.PublicVersion, rep.EG.ModuleName)
		fmt.Printf("  EG state     : %s (hook %s, Cave #0 non-zero=%d B)\n", rep.EG.State, rep.EG.HookWordHex, rep.EG.Cave0NonZero)
		if manifest != nil {
			fmt.Printf("  Manifest     : OK (%s, size=%d B, crc32=%s)\n", manifest.StubFile, manifest.StubSize, manifest.StubCRCHex)
		}
		if rep.BaselineCompared {
			fmt.Printf("  Baseline     : %s (%s -> %s)\n", *inPath, rep.BaselineIdentity, rep.EG.RuntimeIdentity)
			fmt.Printf("  Untouched    : %d/4 modules byte-identical (%s)\n", len(rep.UntouchedModules), strings.Join(rep.UntouchedModules, ", "))
			fmt.Printf("  EG diff acct : 0 unexpected bytes outside allowed windows:\n")
			for _, w := range rep.EGWindows {
				fmt.Printf("    %-22s [0x%07x..+0x%x] changed=%d B\n", w.Name, w.Offset, w.Length, w.ChangedBytes)
			}
		}
		return 0
	}

	// Mode 3: Patch (default) or Revert (--revert)
	if strings.TrimSpace(*inPath) == "" {
		fmt.Fprintln(os.Stderr, "--in is required")
		return 2
	}
	if strings.TrimSpace(*outPath) == "" {
		fmt.Fprintln(os.Stderr, "--out is required (or pass --check / --verify)")
		return 2
	}
	if !*revert && len(stubBytes) == 0 {
		fmt.Fprintln(os.Stderr, "--stub (or --manifest resolving sibling ml_stub.bin) is required unless --revert, --check, or --verify is set")
		return 2
	}

	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 patch-bin failed reading --in: %v\n", err)
		return 1
	}

	outRaw, rep, err := z8.PatchZ8Bin(raw, z8.Z8PatchBinOptions{
		Z8PatchOptions: fwunpack.Z8PatchOptions{
			Version:      *version,
			Tag:          *tag,
			KeepVersion:  *keepVersion,
			Upgrade:      *upgrade,
			Revert:       *revert,
			Stub:         stubBytes,
			KeyPath:      *keyPath,
			FirmwarePath: *inPath,
			Auth:         authOpts,
		},
		Manifest:     manifest,
		ManifestPath: strings.TrimSpace(*manifestPath),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "z8 patch-bin failed: %v\n", err)
		return 1
	}

	if err := writeFileAtomic(*outPath, outRaw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "z8 patch-bin failed writing --out: %v\n", err)
		return 1
	}

	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return 0
	}

	label := strings.ToUpper(rep.Mode)
	fmt.Printf("%s OK: %s -> %s (%d B)\n", label, *inPath, *outPath, len(outRaw))
	fmt.Printf("  Identity     : %s (%s) -> %s (%s)\n", rep.InputIdentity, rep.InputModuleName, rep.OutputIdentity, rep.OutputModuleName)
	if rep.Mode == "revert" {
		fmt.Printf("  Cave #0/Hook : zeroed 4096 B @ 0x%08x, hook 0x%08x = 0x%08x (stock)\n",
			fwunpack.Z8V312Cave0VA, fwunpack.Z8V312HookVA, uint32(fwunpack.Z8V312HookStockOp))
	} else {
		fmt.Printf("  Cave #0/Hook : %d B stub (padded 4096 B, crc32=%s) @ 0x%08x, hook 0x%08x = 0x%08x\n",
			rep.StubLength, rep.StubCRC32Hex, fwunpack.Z8V312Cave0VA, fwunpack.Z8V312HookVA, uint32(fwunpack.Z8V312HookPatchOp))
	}
	if rep.ManifestVerified {
		fmt.Printf("  Manifest     : verified (%s)\n", rep.ManifestPath)
	}
	fmt.Printf("  XOR key      : %s\n", rep.KeySource)
	fmt.Printf("  Outer SHA-1  : verified (%s)\n", rep.AuthSource)
	if rep.AuthSavedTo != "" {
		fmt.Printf("  Auth cached  : %s (mode 0600)\n", rep.AuthSavedTo)
	}
	fmt.Printf("  CRCs         : EG=%s, Body=%s (whitelist + guards + canary + round-trip verified, 4/4 untouched modules byte-identical, 0 unexpected EG diffs)\n",
		rep.EGCRC16Hex, rep.BodyCRC16Hex)
	return 0
}
