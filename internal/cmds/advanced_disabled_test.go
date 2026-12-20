//go:build !(full || service_mod)

package cmds

import "testing"

func TestDefaultCommandGuards(t *testing.T) {
	b := &Builder{}

	// Public build ALLOWS strictly JP (0x00) and CN (0x09) destination switching via 0xF004 (p3=0).
	for _, okCmd := range []Command{
		b.Z8WritePublicRegion(Z8DestJP, Z8DefaultWirelessJP),
		b.Z8WritePublicRegion(Z8DestCN, Z8DefaultWirelessCN),
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{Z8DestJP, Z8DefaultWirelessJP, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{Z8DestCN, Z8DefaultWirelessCN, 0, 0}),
	} {
		if okCmd.Refused || okCmd.Wire.Code != 0x94fe {
			t.Fatalf("public JP/CN region switch unexpectedly blocked: %+v", okCmd)
		}
	}

	// Non-JP/CN regions, p3!=0, malformed 0xF004, and all 4 prohibited service features
	// (language unlock/mod, serial write, shutter write, log clear) MUST remain scrubbed.
	for _, c := range []Command{
		b.MemWrite(0xf004, 0, 0, []byte{1}),
		b.MemWrite(0xf004, 0, 0, []byte{Z8DestJP, Z8DefaultWirelessJP, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{4, 1, 0, 0}),                  // EU forbidden in public
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{2, 0x16, 0, 0}),               // US forbidden in public
		b.Raw(0x94fe, []uint32{0xf004, 4, 1, 0, 0}, []byte{Z8DestJP, 0x03, 0, 0}),        // p3=1 forbidden
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{Z8DestCN, 0x00, 0, 0}),        // invalid wireless
		b.MemWrite(0xf047, 8, 0, []byte{1, 0, 0, 0}),
		b.MemWrite(0xf048, 0, 0, []byte{1}),
		b.MemWrite(0xf049, 2, 0, []byte{1, 0, 0, 0}),
		b.MemWrite(0xf026, 0, 0, []byte("2016816\x00")),
		b.MemWrite(0xf02e, 0x10, 0, []byte{1}),
		b.MemWrite(0xf02e, 0x08, 0, make([]byte, 0x10)),
		b.MemAreaCtrl(0xf04d),
		b.MemAreaCtrl(0xf04b),
		b.Raw(0xfd80, []uint32{0, 0, 0}, []byte("1234567")),
		b.Raw(0xfdc1, []uint32{0, 0, 0}, []byte("1234567")),
		b.Raw(0x94fd, []uint32{0xf04d, 0, 0, 0, 0}, nil),
		b.Raw(0x94fd, []uint32{0xf04b, 0, 0, 0, 0}, nil),
		b.Raw(0x94fe, []uint32{0xf047, 8, 0, 0, 0}, []byte{1, 0, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf049, 2, 4, 0, 0}, []byte{1, 0, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf026, 0, 8, 0, 0}, []byte("2016816\x00")),
		b.Raw(0x94fe, []uint32{0xf02e, 0x10, 1, 0, 0}, []byte{1}),
		b.Raw(0x94fe, []uint32{0xf02e, 0x10, 0, 0, 0}, []byte{1}),
	} {
		if !c.Refused || c.Wire.Code != 0 || c.RefuseReason != UnsupportedCommandReason {
			t.Fatalf("guard failed for %s: %+v", c.Name, c)
		}
	}
}
