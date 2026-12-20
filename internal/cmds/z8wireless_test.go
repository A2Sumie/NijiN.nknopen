// SPDX-License-Identifier: Apache-2.0
package cmds

import "testing"

func TestZ8WirelessProfilesAndWriteOnly(t *testing.T) {
	if len(Z8WirelessProfiles) != 47 {
		t.Fatalf("Z8WirelessProfiles count = %d, want 47", len(Z8WirelessProfiles))
	}
	for c := uint8(0); c <= Z8MaxWirelessCode; c++ {
		_, ok := LookupZ8WirelessProfile(c)
		if ok != ValidZ8WirelessCode(c) {
			t.Fatalf("code 0x%02x profile=%v valid=%v", c, ok, ValidZ8WirelessCode(c))
		}
	}
	b := &Builder{}
	w := b.Z8WriteWirelessOnly(0x06)
	if w.Refused || !w.Danger {
		t.Fatalf("Z8WriteWirelessOnly(0x06) unexpected state: refused=%v danger=%v reason=%q", w.Refused, w.Danger, w.RefuseReason)
	}
	if w.Wire.Code != 0x94fe || len(w.Wire.Params) != 5 || w.Wire.Params[0] != 0xf005 || w.Wire.Params[1] != 0x06 || len(w.Data) != 1 || w.Data[0] != 0x06 {
		t.Fatalf("unexpected 0xF005 wire packet: %+v data=%x", w.Wire, w.Data)
	}
	for _, bad := range []uint8{0x00, 0x0b, 0x0c, 0x0d, 0x1a, 0x1b, 0x1c, 0x36} {
		if c := b.Z8WriteWirelessOnly(bad); !c.Refused {
			t.Fatalf("expected invalid wireless code 0x%02x to be refused", bad)
		}
	}
}
