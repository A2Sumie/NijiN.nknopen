// Package transport — platform-neutral WPD COM vtable layout, read-size
// negotiation, and Nikon VID selection helpers. Kept untagged so unit tests
// exercise these invariants on every host OS as well as Windows.
package transport

import (
	"fmt"
	"strings"
	"unsafe"
)

// Vtable slots of IPortableDevice in the 32-bit COM ABI (PortableDeviceApi.h):
//
//	0x00 QueryInterface (0)   0x04 AddRef (1)         0x08 Release (2)
//	0x0c Open (3)             0x10 SendCommand (4)    0x14 Content (5)
//	0x18 Capabilities (6)     0x1c Cancel (7)         0x20 Close (8)
const (
	slotOpen         uintptr = 0x0c
	slotSendCommand  uintptr = 0x10
	slotContent      uintptr = 0x14
	slotCapabilities uintptr = 0x18
	slotCancel       uintptr = 0x1c
	slotClose        uintptr = 0x20
)

// Vtable slots of IPortableDeviceContent (0x10 Properties) and
// IPortableDeviceProperties (0x14 GetValues).
const (
	slotContentProperties  uintptr = 0x10
	slotPropertiesGetValue uintptr = 0x14
)

// Vtable slots of IPortableDeviceValues (PortableDeviceTypes.h).
const (
	slotGetCount  uintptr = 0x0c
	slotGetAt     uintptr = 0x10
	slotSetValue  uintptr = 0x14
	slotGetValue  uintptr = 0x18
	slotSetString uintptr = 0x1c
	slotGetString uintptr = 0x20
	slotSetU32    uintptr = 0x24
	slotGetU32    uintptr = 0x28
	slotGetError  uintptr = 0x30
	slotSetU64    uintptr = 0x34
	slotGetU64    uintptr = 0x38
	slotSetGuid   uintptr = 0x6c
	slotGetGuid   uintptr = 0x70
	slotSetBuffer uintptr = 0x74
	slotGetBuffer uintptr = 0x78
	slotSetPVColl uintptr = 0x84
	slotGetPVColl uintptr = 0x88
	slotClear     uintptr = 0xa8
)

// Vtable slots of IPortableDevicePropVariantCollection.
const (
	slotPVGetCount uintptr = 0x0c
	slotPVGetAt    uintptr = 0x10
	slotPVAdd      uintptr = 0x14
)

func comVtableOffset(slot32 uintptr) uintptr {
	return (slot32 / 4) * unsafe.Sizeof(uintptr(0))
}

func propVariantSize() int {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		return 24
	}
	return 16
}

// effectiveReadSize resolves the byte count for WPD_COMMAND_MTP_EXT_READ_DATA.
// When the device reported WPD_PROPERTY_MTP_EXT_TRANSFER_TOTAL_DATA_SIZE (> 0)
// during EXECUTE_COMMAND_WITH_DATA_TO_READ, that exact camera-declared payload
// length takes precedence over any caller upper-bound hint (such as 256B for
// variable-length PTP strings).
func effectiveReadSize(requested uint32, discovered uint64) (uint32, error) {
	if discovered > 0 {
		if discovered > uint64(^uint32(0)) {
			return 0, fmt.Errorf("wpd: read size %d exceeds uint32", discovered)
		}
		return uint32(discovered), nil
	}
	if requested != 0 {
		return requested, nil
	}
	return 0, fmt.Errorf("wpd: device returned no read size")
}

func friendlyName(id string) string {
	low := strings.ToLower(id)
	switch {
	case strings.Contains(low, "vid_04b0"):
		return "Nikon WPD device"
	case strings.Contains(low, "vid_"):
		return "WPD device"
	default:
		return "WPD interface"
	}
}

// selectDefaultDeviceID prefers a Nikon WPD interface (VID 0x04B0) when
// multiple WPD devices (phones, media players, card readers) are attached.
func selectDefaultDeviceID(devs []Device) string {
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.ID), "vid_04b0") {
			return d.ID
		}
	}
	if len(devs) > 0 {
		return devs[0].ID
	}
	return ""
}
