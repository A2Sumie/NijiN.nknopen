// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors

package cardprep

import (
	"encoding/binary"
	"testing"

	"nknopen/internal/sappimg"
)

func TestStageOfflineStubInstallAndUninstallVerify(t *testing.T) {
	dir := t.TempDir()
	sappBin, err := sappimg.PackSAPP("Z8", make([]byte, 256))
	if err != nil {
		t.Fatalf("PackSAPP: %v", err)
	}
	if _, err := StageBootBytes(dir, DefaultBootFilename, sappBin); err != nil {
		t.Fatalf("StageBootBytes: %v", err)
	}

	stub := make([]byte, 2048)
	binary.LittleEndian.PutUint32(stub[0:4], 0xD503201F)
	if _, err := StageOfflineStubInstall(dir, stub); err != nil {
		t.Fatalf("StageOfflineStubInstall: %v", err)
	}
	rep, err := VerifyCardMount(dir)
	if err != nil {
		t.Fatalf("VerifyCardMount install: %v", err)
	}
	if len(rep.Issues) > 0 || !rep.HasOfflineRec || !rep.OfflineRecOK {
		t.Fatalf("expected clean INSTALL_STUB verification, got issues=%v desc=%q", rep.Issues, rep.OfflineRecDesc)
	}

	if _, err := StageOfflineStubUninstall(dir); err != nil {
		t.Fatalf("StageOfflineStubUninstall: %v", err)
	}
	rep2, err := VerifyCardMount(dir)
	if err != nil {
		t.Fatalf("VerifyCardMount uninstall: %v", err)
	}
	if len(rep2.Issues) > 0 || !rep2.HasOfflineRec || !rep2.OfflineRecOK {
		t.Fatalf("expected clean UNINSTALL_STUB verification, got issues=%v desc=%q", rep2.Issues, rep2.OfflineRecDesc)
	}
}

func TestStageTouchKitParksTriggersAndVerifiesReady(t *testing.T) {
	dir := t.TempDir()
	sappBin, err := sappimg.PackSAPP("Z8", make([]byte, 256))
	if err != nil {
		t.Fatalf("PackSAPP: %v", err)
	}
	// Pre-seed headless triggers that StageTouchKit(ClearAutoTriggers=true) must safely park.
	if _, err := StageOfflineBackupTrigger(dir, BackupTriggerOptions{Model: "Z8", Scope: "ALL"}); err != nil {
		t.Fatalf("StageOfflineBackupTrigger: %v", err)
	}
	if _, err := StageOfflineStubUninstall(dir); err != nil {
		t.Fatalf("StageOfflineStubUninstall: %v", err)
	}

	stub := make([]byte, 2048)
	binary.LittleEndian.PutUint32(stub[0:4], 0xD503201F)
	res, err := StageTouchKit(dir, TouchKitOptions{
		SAPPData:          sappBin,
		StubData:          stub,
		ClearAutoTriggers: true,
	})
	if err != nil {
		t.Fatalf("StageTouchKit: %v", err)
	}
	if len(res.ParkedTriggers) != 2 {
		t.Fatalf("expected 2 parked triggers (NKNBKP.TXT + NKNREC.TXT), got %+v", res.ParkedTriggers)
	}
	rep, err := VerifyCardMount(dir)
	if err != nil {
		t.Fatalf("VerifyCardMount: %v", err)
	}
	if len(rep.Issues) > 0 || !rep.TouchUIReady || !rep.HasMLStub || !rep.MLStubOK {
		t.Fatalf("expected TouchUIReady+MLStubOK with 0 issues, got issues=%v touch=%v stub=%v/%v",
			rep.Issues, rep.TouchUIReady, rep.HasMLStub, rep.MLStubOK)
	}
}
