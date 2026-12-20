//go:build !(full || service_mod)

package transport

import (
	"testing"

	"nknopen/internal/cmds"
)

func extraBlockedCommands(b *cmds.Builder) []cmds.Command {
	return []cmds.Command{
		b.MemWrite(0xf004, 0, 0, []byte{0x09, 0x19}),
		b.Z8WritePublicRegion(0x04, 0x19), // EU blocked in public
		b.Z8WritePublicRegion(0x02, 0x16), // US blocked in public
		b.Raw(0x94fe, []uint32{0xf004, 4, 0, 0, 0}, []byte{0x04, 0x03, 0, 0}),
		b.Raw(0x94fe, []uint32{0xf004, 4, 1, 0, 0}, []byte{0x00, 0x03, 0, 0}),
		b.MemWrite(0xf02e, 0x10, 0, []byte{1}),
		b.MemWrite(0xf026, 0, 0, []byte("2016816\x00")),
		b.MemWrite(0xf047, 0, 0, []byte{1, 0, 0, 0}),
		b.Raw(0xfd80, []uint32{0, 0, 0}, []byte("1234567")),
		b.Raw(0xfdc1, []uint32{0, 0, 0}, []byte("1234567")),
		b.Raw(0x94fd, []uint32{0xf04d, 0, 0, 0, 0}, nil),
		b.Raw(0x94fd, []uint32{0xf04b, 0, 0, 0, 0}, nil),
		b.Raw(0x94fe, []uint32{0xf047, 0, 0, 0, 0}, []byte{1}),
		b.Raw(0x94fe, []uint32{0xf02e, 0x10, 0, 0, 0}, []byte{1}),
	}
}

func TestPublicZ8RegionJPCNRoundTripOnSim(t *testing.T) {
	sim := NewSim()
	sim.AreaBytes[0xf02d][0x10] = 1 // ensure 0xF004 factory reset clears RID 0x08[0x10] -> 0
	s, err := sim.Open("")
	if err != nil {
		t.Fatalf("open sim: %v", err)
	}
	defer s.Close()
	b := &cmds.Builder{}
	if res, err := s.Exec(b.AreaOpen()); err != nil || !res.OK {
		t.Fatalf("AreaOpen failed: %+v %v", res, err)
	}

	// Switch CN (0x09) -> JP (0x00) preserving wireless 0x19.
	if res, err := s.Exec(b.Z8WritePublicRegion(cmds.Z8DestJP, cmds.Z8DefaultWirelessCN)); err != nil || !res.OK {
		t.Fatalf("switch -> JP failed: %+v %v", res, err)
	}
	rb, err := s.Exec(b.Z8ReadRegion())
	if err != nil || !rb.OK || len(rb.Data) < 2 || rb.Data[0] != cmds.Z8DestJP || rb.Data[1] != cmds.Z8DefaultWirelessCN {
		t.Fatalf("readback JP mismatch: %+v %v", rb, err)
	}
	if sim.AreaBytes[0xf02d][0x10] != 0 {
		t.Fatalf("expected 0xF004 reset to keep RID 0x08[0x10]=0, got 0x%02x", sim.AreaBytes[0xf02d][0x10])
	}

	// Switch JP (0x00) -> CN (0x09) with JP wireless 0x03.
	if res, err := s.Exec(b.Z8WritePublicRegion(cmds.Z8DestCN, cmds.Z8DefaultWirelessJP)); err != nil || !res.OK {
		t.Fatalf("switch -> CN failed: %+v %v", res, err)
	}
	rb, err = s.Exec(b.Z8ReadRegion())
	if err != nil || !rb.OK || len(rb.Data) < 2 || rb.Data[0] != cmds.Z8DestCN || rb.Data[1] != cmds.Z8DefaultWirelessJP {
		t.Fatalf("readback CN mismatch: %+v %v", rb, err)
	}
}
