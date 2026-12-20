// SPDX-License-Identifier: Apache-2.0
package z8

import (
	"testing"
)

func TestBuildFullDumpPlanAndValidation(t *testing.T) {
	if p, err := ParseFullDumpProfile("core"); err != nil || p != FullDumpCore {
		t.Fatalf("ParseFullDumpProfile(core): %v %v", p, err)
	}
	if p, err := ParseFullDumpProfile("bank-a"); err != nil || p != FullDumpBankA {
		t.Fatalf("ParseFullDumpProfile(bank-a): %v %v", p, err)
	}
	if p, err := ParseFullDumpProfile("full"); err != nil || p != FullDumpFull {
		t.Fatalf("ParseFullDumpProfile(full): %v %v", p, err)
	}
	if _, err := ParseFullDumpProfile("bogus"); err == nil {
		t.Fatal("expected error for bogus profile")
	}

	core := BuildFullDumpPlan(FullDumpCore)
	bankA := BuildFullDumpPlan(FullDumpBankA)
	full := BuildFullDumpPlan(FullDumpFull)
	if len(core) != 13 || len(bankA) != 15 || len(full) != 21 {
		t.Fatalf("unexpected segment counts core=%d bankA=%d full=%d", len(core), len(bankA), len(full))
	}
	var sum uint64
	for _, s := range full {
		if s.Length == 0 || s.Length > NKNDumpMaxLen {
			t.Fatalf("segment %s invalid length %d", s.Fname, s.Length)
		}
		if _, err := EncodeMemDumpReq(MemDumpFileReq{Fname: "F001\\" + s.Fname, Flags: NKNMemFlagSkipUnmapped}); err != nil {
			t.Fatalf("segment %s failed EncodeMemDumpReq: %v", s.Fname, err)
		}
		sum += s.Length
	}
	if sum < 4*1024*1024*1024 {
		t.Fatalf("expected >= 4 GiB total physical full plan, got %d B", sum)
	}

	if sub, err := SanitizeFullDumpSubDir("f261214"); err != nil || sub != "F261214" {
		t.Fatalf("SanitizeFullDumpSubDir failed: %q %v", sub, err)
	}
	for _, bad := range []string{"TOO_LONG_DIR", "../BAD", "A\\B", "BAD:1"} {
		if _, err := SanitizeFullDumpSubDir(bad); err == nil {
			t.Fatalf("SanitizeFullDumpSubDir(%q) unexpectedly succeeded", bad)
		}
	}
}
