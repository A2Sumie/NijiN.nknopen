package ptp

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestDecodeRejectsTrailingBytes(t *testing.T) {
	raw := NewCommand(OCOpenSession, 1, 1).Encode()
	raw = append(raw, 0)
	if _, err := Decode(raw); !errors.Is(err, ErrBadLength) {
		t.Fatalf("Decode accepted trailing data: %v", err)
	}
}

func TestDecodeRejectsPartialParameterWord(t *testing.T) {
	raw := make([]byte, HeaderSize+1)
	binary.LittleEndian.PutUint32(raw, uint32(len(raw)))
	binary.LittleEndian.PutUint16(raw[4:], TypeCommand)
	if _, err := Decode(raw); !errors.Is(err, ErrBadLength) {
		t.Fatalf("Decode accepted a partial parameter word: %v", err)
	}
}

func TestDecodeRejectsDeclaredLengthSmallerThanBuffer(t *testing.T) {
	raw := NewData(0x94ff, 7, []byte{1, 2, 3}).Encode()
	raw = append(raw, 4, 5)
	if _, err := Decode(raw); !errors.Is(err, ErrBadLength) {
		t.Fatalf("Decode ignored bytes beyond declared length: %v", err)
	}
}

func TestPTPStringCodecRoundTrip(t *testing.T) {
	enc := EncodePTPString("20261122T134500")
	if len(enc) != 33 || enc[0] != 16 {
		t.Fatalf("EncodePTPString len=%d count=%d", len(enc), enc[0])
	}
	got, err := DecodePTPString(enc)
	if err != nil || got != "20261122T134500" {
		t.Fatalf("DecodePTPString=%q err=%v", got, err)
	}
	empty := EncodePTPString("")
	if len(empty) != 1 || empty[0] != 0 {
		t.Fatalf("empty EncodePTPString=%x", empty)
	}
	if s, err := DecodePTPString(empty); err != nil || s != "" {
		t.Fatalf("empty DecodePTPString=%q err=%v", s, err)
	}
}

func TestDualLayerResponseCheck(t *testing.T) {
	if eff, ok := CheckResponse(0x94ff, RCOK, []uint32{0x201d, 0, 0, 0, 0}, false); ok || eff != 0x201d {
		t.Fatalf("expected inner 0x201d failure, got eff=0x%x ok=%v", eff, ok)
	}
	if eff, ok := CheckResponse(0x94fd, RCOK, []uint32{0x201e, 0, 0, 0, 0}, true); !ok || eff != 0x201e {
		t.Fatalf("expected idempotent 0x201e success, got eff=0x%x ok=%v", eff, ok)
	}
}
