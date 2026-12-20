// SPDX-License-Identifier: Apache-2.0
package cmds

import "testing"

func TestZ8PublicRegionJPAndCNOnly(t *testing.T) {
	b := &Builder{}

	// Verify exact verified JP (0x00) and CN (0x09) destination parsing.
	for _, tc := range []struct {
		in   string
		want uint8
	}{
		{"JP", Z8DestJP},
		{"jp", Z8DestJP},
		{"Japan", Z8DestJP},
		{"0x00", Z8DestJP},
		{"0", Z8DestJP},
		{"CN", Z8DestCN},
		{"cn", Z8DestCN},
		{"China", Z8DestCN},
		{"PRC", Z8DestCN},
		{"0x09", Z8DestCN},
		{"9", Z8DestCN},
	} {
		got, ok := ParseZ8PublicDestination(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("ParseZ8PublicDestination(%q) = (0x%02x, %v), want (0x%02x, true)", tc.in, got, ok, tc.want)
		}
	}

	// Non-JP/CN regions MUST be rejected by public parser and builder.
	for _, bad := range []string{"", "KR", "US", "USA", "CA", "EU", "EUROPE", "AS1", "AS2", "CIS", "IN", "OT", "0x01", "0x02", "0x04", "0x0a", "0x0b"} {
		if _, ok := ParseZ8PublicDestination(bad); ok {
			t.Fatalf("ParseZ8PublicDestination(%q) unexpectedly accepted", bad)
		}
	}

	// Valid JP and CN writes build exact 0x94FE [0xf004, 4, 0, 0, 0] + [dest, wire, 0, 0].
	for _, tc := range []struct {
		dest uint8
		wire uint8
	}{
		{Z8DestJP, Z8DefaultWirelessJP},
		{Z8DestJP, Z8DefaultWirelessCN},
		{Z8DestCN, Z8DefaultWirelessCN},
		{Z8DestCN, Z8DefaultWirelessJP},
	} {
		c := b.Z8WritePublicRegion(tc.dest, tc.wire)
		if c.Refused || !c.Danger {
			t.Fatalf("Z8WritePublicRegion(0x%02x, 0x%02x) unexpected: refused=%v danger=%v reason=%q",
				tc.dest, tc.wire, c.Refused, c.Danger, c.RefuseReason)
		}
		if c.Wire.Code != 0x94fe || len(c.Wire.Params) != 5 ||
			c.Wire.Params[0] != 0xf004 || c.Wire.Params[1] != 4 || c.Wire.Params[2] != 0 || c.Wire.Params[3] != 0 || c.Wire.Params[4] != 0 {
			t.Fatalf("unexpected wire container: %+v", c.Wire)
		}
		if len(c.Data) != 4 || c.Data[0] != tc.dest || c.Data[1] != tc.wire || c.Data[2] != 0 || c.Data[3] != 0 {
			t.Fatalf("unexpected payload: %x", c.Data)
		}
	}

	// Non-JP/CN destinations or invalid wireless codes MUST be refused.
	for _, badDest := range []uint8{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0b} {
		c := b.Z8WritePublicRegion(badDest, Z8DefaultWirelessCN)
		if !c.Refused || !c.Danger {
			t.Fatalf("expected dest 0x%02x refused in public builder: %+v", badDest, c)
		}
	}
	for _, badWire := range []uint8{0x00, 0x0b, 0x0c, 0x0d, 0x1a, 0x1b, 0x1c, 0x36} {
		c := b.Z8WritePublicRegion(Z8DestJP, badWire)
		if !c.Refused || !c.Danger {
			t.Fatalf("expected invalid wireless 0x%02x refused: %+v", badWire, c)
		}
	}
}
