package transport

import (
	"testing"
	"unsafe"
)

func TestCOMVtableOffsetUsesMethodOrdinals(t *testing.T) {
	word := unsafe.Sizeof(uintptr(0))
	tests := []struct {
		name   string
		slot32 uintptr
		index  uintptr
	}{
		{"release", 0x08, 2},
		{"open", slotOpen, 3},
		{"send command", slotSendCommand, 4},
		{"content", slotContent, 5},
		{"capabilities", slotCapabilities, 6},
		{"cancel", slotCancel, 7},
		{"close", slotClose, 8},
		{"set uint32", slotSetU32, 9},
		{"get error", slotGetError, 12},
		{"get uint64", slotGetU64, 14},
		{"get pv collection", slotGetPVColl, 34},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := comVtableOffset(tt.slot32), tt.index*word; got != want {
				t.Fatalf("offset=0x%x want 0x%x (slot32=0x%x word=%d)", got, want, tt.slot32, word)
			}
		})
	}
}

func TestPropVariantSize(t *testing.T) {
	want := 16
	if unsafe.Sizeof(uintptr(0)) == 8 {
		want = 24
	}
	if got := propVariantSize(); got != want {
		t.Fatalf("PROPVARIANT size=%d want %d", got, want)
	}
}

func TestEffectiveReadSize(t *testing.T) {
	if got, err := effectiveReadSize(0, 1234); err != nil || got != 1234 {
		t.Fatalf("discovered size: got=%d err=%v", got, err)
	}
	// Camera-declared total size must win over caller upper-bound hint (e.g. 256B string buffer vs 19B actual).
	if got, err := effectiveReadSize(256, 19); err != nil || got != 19 {
		t.Fatalf("discovered beats hint: got=%d err=%v", got, err)
	}
	if got, err := effectiveReadSize(512, 0); err != nil || got != 512 {
		t.Fatalf("fallback explicit size: got=%d err=%v", got, err)
	}
	if _, err := effectiveReadSize(0, 0); err == nil {
		t.Fatal("missing size must be rejected")
	}
	if _, err := effectiveReadSize(256, uint64(^uint32(0))+1); err == nil {
		t.Fatal("overflowing size must be rejected")
	}
}

func TestSelectDefaultDeviceIDPrefersNikonVID(t *testing.T) {
	devs := []Device{
		{ID: `\\?\usb#vid_05ac&pid_12a8#1`, Name: "WPD device"},
		{ID: `\\?\usb#vid_04b0&pid_0451#6000001`, Name: "Nikon WPD device"},
	}
	if got := selectDefaultDeviceID(devs); got != devs[1].ID {
		t.Fatalf("selectDefaultDeviceID=%q want %q", got, devs[1].ID)
	}
}
