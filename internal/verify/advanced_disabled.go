//go:build !(full || service_mod)

package verify

import "nknopen/internal/cmds"

func verifyAdvancedGuards(b *cmds.Builder) error {
	// Public build allows strictly JP (0x00) and CN (0x09) destination switching via 0xF004 (p3=0).
	for _, c := range []cmds.Command{
		b.Z8WritePublicRegion(cmds.Z8DestJP, cmds.Z8DefaultWirelessJP),
		b.Z8WritePublicRegion(cmds.Z8DestCN, cmds.Z8DefaultWirelessCN),
	} {
		if c.Refused || !c.Danger || c.Wire.Code != 0x94fe || len(c.Wire.Params) != 5 || c.Wire.Params[0] != 0xf004 || c.Wire.Params[1] != 4 || c.Wire.Params[2] != 0 {
			return fail("public JP/CN region command invalid: %s refused=%v wire=%+v", c.Name, c.Refused, c.Wire)
		}
	}
	for _, c := range []cmds.Command{
		b.Z8WritePublicRegion(0x04, cmds.Z8DefaultWirelessCN),
		b.Z8WritePublicRegion(0x02, 0x16),
	} {
		if !c.Refused || !c.Danger {
			return fail("non-JP/CN public region command must refuse: %s", c.Name)
		}
	}
	for _, c := range []cmds.Command{
		b.MemWrite(0xf004, 0, 0, []byte{1}),
		b.MemWrite(0xf02e, 0x10, 0, []byte{1}),
		b.MemWrite(0xf026, 0, 0, []byte("2016816\x00")),
		b.MemWrite(0xf047, 0, 0, []byte{1, 0, 0, 0}),
		b.MemAreaCtrl(0xf04d),
		b.MemAreaCtrl(0xf04b),
		b.Raw(0xfd80, []uint32{0, 0, 0}, []byte("1234567")),
		b.Raw(0xfdc1, []uint32{0, 0, 0}, []byte("1234567")),
		b.Raw(0x94fd, []uint32{0xf04d, 0, 0, 0, 0}, nil),
		b.Raw(0x94fd, []uint32{0xf04b, 0, 0, 0, 0}, nil),
		b.Raw(0x94fe, []uint32{0xf004, 0, 0, 0, 0}, []byte{1}),
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{0x04, 0x03, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf004, 4, 1, 0, 0}, []byte{0x00, 0x03, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf02e, 0x10, 0, 0, 0}, []byte{1}),
		b.Raw(0x94fe, []uint32{0xf047, 0, 0, 0, 0}, []byte{1}),
	} {
		if !c.Refused || c.Wire.Code != 0 || c.RefuseReason != cmds.UnsupportedCommandReason {
			return fail("blocked command %s: refused=%v code=0x%x", c.Name, c.Refused, c.Wire.Code)
		}
	}
	return nil
}

func verifyAdvancedRefusalList(_ *cmds.Builder) []cmds.Command {
	return nil
}

func verifyAdvancedSurface(_ *cmds.Builder) error {
	return nil
}

func verifyAdvancedZ8Service(_ *cmds.Builder) error {
	return nil
}
