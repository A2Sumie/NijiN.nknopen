// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 nknopen contributors

package sapp

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestNorErase4KGuardsAndSurgicalStubLifecycle(t *testing.T) {
	sim, err := NewSimDevice("Z8")
	if err != nil {
		t.Fatalf("NewSimDevice: %v", err)
	}
	conn := sim.StartPipe()
	defer conn.Close()
	client := NewClient(conn)

	hello, err := client.Hello()
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if hello.CapsLo&CapNorErase4K == 0 {
		t.Fatalf("expected CapNorErase4K in CapsLo=0x%04x", hello.CapsLo)
	}

	// 1. Negative guards: BootFW, Tail, bad alignment, CRC mismatch.
	if err := client.NorErase4K(0x00000000, 0, FlagAllowTailDanger); !IsProtoStatus(err, StatusDangerBlocked) {
		t.Fatalf("expected BootFW DANGER_BLOCKED, got %v", err)
	}
	if err := client.NorErase4K(0x05980000, 0, 0); !IsProtoStatus(err, StatusDangerBlocked) {
		t.Fatalf("expected Tail DANGER_BLOCKED, got %v", err)
	}
	h196, err := client.NorHash(Z8StubCave0Off, Z8Subsector4K)
	if err != nil {
		t.Fatalf("NorHash 0x196000: %v", err)
	}
	if err := client.NorErase4K(Z8StubCave0Off, h196.CRC32^0x55AA55AA, 0); !IsProtoStatus(err, StatusCRCMismatch) {
		t.Fatalf("expected CRC_MISMATCH, got %v", err)
	}

	// Snapshot entire pre-install state of Cave #0, neighbors, canary, and hook subsector.
	orig195, _ := client.NorRead(Z8StubCave0Off-Z8Subsector4K, Z8Subsector4K)
	orig196, _ := client.NorRead(Z8StubCave0Off, Z8Subsector4K)
	orig197, _ := client.NorRead(Z8StubCave0Off+Z8Subsector4K, Z8Subsector4K)
	origCanary, _ := client.NorRead(Z8StubCanaryOff, Z8Subsector4K*2)
	origHook, _ := client.NorRead(Z8StubHookSecOff, Z8Subsector4K)

	// 2. Fresh surgical 8 KiB install.
	stubV1 := make([]byte, 2048)
	binary.LittleEndian.PutUint32(stubV1[0:4], 0xD503201F)
	for i := 4; i < len(stubV1); i++ {
		stubV1[i] = byte((i*7 + 13) & 0xFF)
	}
	res1, err := client.InstallModStub(stubV1, nil)
	if err != nil {
		t.Fatalf("InstallModStub v1: %v", err)
	}
	if !res1.CanaryPassed || res1.SubsectorsDone != 2 || res1.HookBefore != Z8StubStockOpcode || res1.HookAfter != Z8StubPatchOpcode {
		t.Fatalf("unexpected install v1 result: %+v", res1)
	}

	// Verify Cave #0 programmed, hook flipped, canary restored to 0x00, neighbors untouched.
	got196, _ := client.NorRead(Z8StubCave0Off, Z8Subsector4K)
	want196 := make([]byte, Z8Subsector4K)
	copy(want196, stubV1)
	if !bytes.Equal(got196, want196) {
		t.Fatalf("Cave #0 mismatch after install")
	}
	gotHook, _ := client.NorRead(Z8StubHookSecOff, Z8Subsector4K)
	if binary.LittleEndian.Uint32(gotHook[Z8StubHookInSec:Z8StubHookInSec+4]) != Z8StubPatchOpcode {
		t.Fatalf("hook word not patched")
	}
	got195, _ := client.NorRead(Z8StubCave0Off-Z8Subsector4K, Z8Subsector4K)
	got197, _ := client.NorRead(Z8StubCave0Off+Z8Subsector4K, Z8Subsector4K)
	gotCanary, _ := client.NorRead(Z8StubCanaryOff, Z8Subsector4K*2)
	if !bytes.Equal(got195, orig195) || !bytes.Equal(got197, orig197) || !bytes.Equal(gotCanary, origCanary) {
		t.Fatalf("neighbor or canary drifted after install")
	}

	// 3. In-place upgrade (hook already patched -> only 1 subsector rewritten).
	stubV2 := make([]byte, 2124)
	binary.LittleEndian.PutUint32(stubV2[0:4], 0x14000001)
	for i := 4; i < len(stubV2); i++ {
		stubV2[i] = byte((i*11 + 3) & 0xFF)
	}
	res2, err := client.InstallModStub(stubV2, nil)
	if err != nil {
		t.Fatalf("InstallModStub v2 upgrade: %v", err)
	}
	if res2.SubsectorsDone != 1 || res2.HookBefore != Z8StubPatchOpcode || res2.HookAfter != Z8StubPatchOpcode {
		t.Fatalf("expected 1-subsector in-place upgrade, got %+v", res2)
	}

	// 4. Surgical uninstall -> 100% byte-identical factory restoration!
	res3, err := client.UninstallModStub(nil)
	if err != nil {
		t.Fatalf("UninstallModStub: %v", err)
	}
	if !res3.CanaryPassed || res3.SubsectorsDone != 2 || res3.HookBefore != Z8StubPatchOpcode || res3.HookAfter != Z8StubStockOpcode {
		t.Fatalf("unexpected uninstall result: %+v", res3)
	}
	restored196, _ := client.NorRead(Z8StubCave0Off, Z8Subsector4K)
	restoredHook, _ := client.NorRead(Z8StubHookSecOff, Z8Subsector4K)
	if crc32.ChecksumIEEE(restored196) != crc32.ChecksumIEEE(orig196) || !bytes.Equal(restored196, orig196) {
		t.Fatalf("Cave #0 not byte-identical after uninstall")
	}
	if !bytes.Equal(restoredHook, origHook) {
		t.Fatalf("0xD6A000 subsector not byte-identical after uninstall")
	}
}
