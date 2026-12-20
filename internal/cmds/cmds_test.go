package cmds

import (
	"strings"
	"testing"
	"time"
)

func TestBuilderShapes(t *testing.T) {
	b := &Builder{}

	r := b.MemRead(0xf006, 0x100, 0x80, 0)
	if r.Ctor.Opcode != 0x94ff || r.Ctor.Argc != 5 {
		t.Fatalf("mem read ctor %+v", r.Ctor)
	}
	if len(r.Msg.Calls) != 3 {
		t.Fatalf("mem read calls %d", len(r.Msg.Calls))
	}
	wantRead := []uint32{0xf006, 0x100, 0x80, 0, 0}
	for i := range wantRead {
		if i >= len(r.Wire.Params) || r.Wire.Params[i] != wantRead[i] {
			t.Fatalf("mem read params %v want %v", r.Wire.Params, wantRead)
		}
	}

	w := b.MemWrite(0xf025, 0x10, 0, []byte{1, 2, 3})
	if !w.Danger {
		t.Fatal("memory write must be flagged dangerous")
	}
	if w.Wire.Code != 0x94fe || w.Ctor.Opcode != 0x94fe || w.Ctor.Ecx != 0xf025 {
		t.Fatalf("write wire=%+v ctor=%+v", w.Wire, w.Ctor)
	}
	wantWrite := []uint32{0xf025, 0x10, 3, 0, 0}
	for i := range wantWrite {
		if i >= len(w.Wire.Params) || w.Wire.Params[i] != wantWrite[i] {
			t.Fatalf("mem write params %v want %v", w.Wire.Params, wantWrite)
		}
	}

	for _, c := range []Command{b.AreaOpen(), b.AreaClose()} {
		if len(c.Wire.Params) != 5 || c.Wire.Params[1] != 0 || len(c.Wire.Payload) != 0 {
			t.Fatalf("area control %+v", c.Wire)
		}
	}
	if b.AreaOpen().Wire.Params[0] != 0xf001 || b.AreaClose().Wire.Params[0] != 0xf002 {
		t.Fatal("area control codes")
	}

	if el := b.ErrorLog("Accident"); el.Wire.Code != 0x94ff ||
		el.Wire.Params[0] != 0xf04c || el.Wire.Params[2] != 0x3c {
		t.Fatalf("errlog %+v", el.Wire.Params)
	}
	if v := b.Version("ICU"); v.Wire.Params[0] != 0xf003 || v.Wire.Params[1] != 4 ||
		v.Wire.Params[2] != 0x80 {
		t.Fatalf("version %+v", v.Wire.Params)
	}

	d := b.SetDateTime(time.Date(2026, 10, 20, 12, 30, 45, 0, time.UTC))
	if !strings.Contains(d.Desc, "20261020T123045") {
		t.Fatalf("datetime desc %q", d.Desc)
	}
	if d.Wire.Code != 0x1016 || len(d.Wire.Params) != 1 || d.Wire.Params[0] != 0x5011 || len(d.Data) != 33 {
		t.Fatalf("datetime wire %+v len=%d", d.Wire, len(d.Data))
	}
	cm := b.ChangeCameraMode(1)
	if cm.Wire.Code != 0x90c2 || len(cm.Wire.Params) != 1 || cm.Wire.Params[0] != 1 {
		t.Fatalf("camera mode %+v", cm.Wire)
	}

	raw := b.Raw(0x1234, []uint32{7, 8}, []byte{9})
	if !raw.Danger || raw.Wire.Code != 0x1234 {
		t.Fatalf("raw %+v", raw)
	}
	if raw.Ctor.Opcode != 0x1234 {
		t.Fatalf("raw ctor %+v", raw.Ctor)
	}

	author := b.DevicePropRead(0x501e)
	if got := author.Msg.Calls[1].Props[1].U32; got != 256 {
		t.Fatalf("author read buffer=%d want 256", got)
	}
	if author.Wire.Params[0] != 0x501e {
		t.Fatalf("author wire params=%v", author.Wire.Params)
	}
}

func TestCommandDescribeMentionsOpcode(t *testing.T) {
	b := &Builder{}
	c := b.BlockWrite([]byte("Gq"))
	s := c.Describe()
	if !strings.Contains(s, "0xfdb2") || !strings.Contains(s, "DANGER") {
		t.Fatalf("describe %q", s)
	}
}

func TestUnknownDomainWritesRefuse(t *testing.T) {
	b := &Builder{}
	for _, c := range []Command{
		b.SetReferenceBodyFlag(true),
		b.ShipmentWrite("mpu_eeprom"),
	} {
		if !c.Refused || !strings.Contains(c.RefuseReason, "写域未定谳") {
			t.Fatalf("%s: refused=%v reason=%q", c.Name, c.Refused, c.RefuseReason)
		}
		if c.Blocked() == "" {
			t.Fatalf("%s: Blocked() empty", c.Name)
		}
		if !c.Danger {
			t.Fatalf("%s: must stay dangerous", c.Name)
		}
		if !strings.Contains(c.Describe(), "0x94fe") {
			t.Fatalf("%s: intended shape must stay visible", c.Name)
		}
	}
	if raw := b.Raw(0x94fd, []uint32{0xf001, 0, 0, 0, 0}, nil); raw.Refused {
		t.Fatal("non-restricted raw console command must stay unblocked")
	}
	if w := b.MemWrite(0xf025, 0, 0, []byte{1}); w.Refused {
		t.Fatal("non-restricted generic mem write must stay unblocked")
	}
}
