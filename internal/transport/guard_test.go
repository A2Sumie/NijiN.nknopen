package transport

import (
	"strings"
	"testing"

	"nknopen/internal/cmds"
	"nknopen/internal/ptp"
)

func TestRefusedWritesNeverReachTheDevice(t *testing.T) {
	b := &cmds.Builder{}
	blocked := append([]cmds.Command{
		b.SetReferenceBodyFlag(true),
		b.ShipmentWrite("mpu_eeprom"),
		b.ShipmentWrite("mpu_from"),
		b.ShipmentWrite("icu"),
	}, extraBlockedCommands(b)...)

	null := &NullTransport{}
	sim := NewSim()
	replay := &ReplayTransport{}
	sessions := map[string]Session{}
	for name, tr := range map[string]Transport{"null": null, "sim": sim, "replay": replay} {
		s, err := tr.Open("")
		if err != nil {
			t.Fatalf("%s open: %v", name, err)
		}
		sessions[name] = s
	}

	for name, s := range sessions {
		for _, c := range blocked {
			res, err := s.Exec(c)
			if err != nil {
				t.Fatalf("%s/%s: refused command must not error: %v", name, c.Name, err)
			}
			if res.OK || !strings.Contains(res.Err, "拒绝发送") {
				t.Fatalf("%s/%s: want local refusal, got %+v", name, c.Name, res)
			}
			if res.Code != ptp.RCInvalidParameter {
				t.Fatalf("%s/%s: refusal code 0x%04x", name, c.Name, res.Code)
			}
		}
	}

	if len(null.Sent) != 0 {
		t.Fatalf("null transport recorded %d refused commands", len(null.Sent))
	}
	if len(sim.Commands) != 0 {
		t.Fatalf("sim transport recorded %d refused commands", len(sim.Commands))
	}

	for name, s := range sessions {
		if name == "sim" {
			if openRes, err := s.Exec(b.AreaOpen()); err != nil || !openRes.OK {
				t.Fatalf("sim area open: %+v %v", openRes, err)
			}
		}
		c := b.MemRead(0xf025, 0, 8, 0)
		if name == "replay" {
			replay.Log = replayLines(c.Wire, ptp.ResponseOK(c.Wire.Code, c.Wire.TransID))
			replay.pos = 0
		}
		res, err := s.Exec(c)
		if err != nil || !res.OK {
			t.Fatalf("%s: read must still send: %+v %v", name, res, err)
		}
	}
	if len(null.Sent) != 1 || len(sim.Commands) != 2 {
		t.Fatal("sendable command was dropped")
	}
}

func TestBlockedMarksKeepTheDangerGate(t *testing.T) {
	b := &cmds.Builder{}
	c := b.SetReferenceBodyFlag(true)
	if !c.Danger || c.Blocked() == "" {
		t.Fatalf("reference_body_flag: danger=%v blocked=%q", c.Danger, c.Blocked())
	}
	if plain := b.MemRead(0xf025, 0, 8, 0); plain.Blocked() != "" {
		t.Fatalf("read must not be blocked: %q", plain.Blocked())
	}
}
