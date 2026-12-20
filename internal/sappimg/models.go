// Package sappimg implements clean-room Nikon EXPEED 7 SAPP boot-image packing,
// header verification, model NOR/NAND geometry tables, and unpacked firmware
// image validation (EG main RTOS and LI Linux NISI volumes).
package sappimg

import "strings"

// Shared EXPEED 7 NOR and NAND geometry constants.
const (
	NORSize128MiB   uint32 = 128 * 1024 * 1024 // 0x08000000
	BootRegionBytes uint32 = 0x160000          // BootFW RID 0x00/0x01 (0x000000..0x15ffff)

	NANDTotalBlocks      uint32 = 1024
	NANDPagesPerBlock    uint32 = 64
	NANDTotalPhysPages   uint32 = NANDTotalBlocks * NANDPagesPerBlock
	NANDPageSize         uint32 = 2048
	NANDOOBSize          uint32 = 64
	NANDOrdinarySpareLen uint32 = 24
	NANDMaxLogicalBlocks uint32 = 861
	NANDMaxLogicalPages  uint32 = NANDMaxLogicalBlocks * NANDPagesPerBlock // 55,104

	LoadAddrDefault uint64 = 0x840200000
	LoadAddrZR      uint64 = 0x800200000
)

// ModelSpec describes one Nikon EXPEED 7 camera body's SAPP header contract,
// card slot/button entry chord, and NOR/NAND flash danger boundaries.
type ModelSpec struct {
	Name            string
	Disc            uint8
	LoadAddr        uint64
	CardSlot        string
	EntryChord      string
	NORSize         uint32
	NORUnitSize     uint32
	TotalUnits      uint32
	BootDangerStart uint32 // inclusive
	BootDangerEnd   uint32 // inclusive
	EGUnitStart     uint32 // inclusive
	EGUnitEnd       uint32 // inclusive
	TailDangerStart uint32 // inclusive
	TailDangerEnd   uint32 // inclusive
	Pad4096         bool
	NANDBlocks      uint32
	NANDPagesPerBlk uint32
}

// Models is the EXPEED 7 model geometry and danger-unit table.
var Models = []ModelSpec{
	{
		Name:            "Z8",
		Disc:            0x02,
		LoadAddr:        LoadAddrDefault,
		CardSlot:        "CFexpress Type B (Slot A ONLY; Z 8 BootFW cannot boot SAPP from SD Slot B)",
		EntryChord:      "ISO + AF-ON + Shutter full",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x10000, // 64 KiB
		TotalUnits:      2048,
		BootDangerStart: 0,
		BootDangerEnd:   21,
		EGUnitStart:     22,
		EGUnitEnd:       1431,
		TailDangerStart: 1432,
		TailDangerEnd:   2047,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
	{
		Name:            "Z9",
		Disc:            0x01,
		LoadAddr:        LoadAddrDefault,
		CardSlot:        "CFexpress slot 1",
		EntryChord:      "AF-ON + Vertical AF-ON + Shutter full (unlock vertical lock)",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x20000, // 128 KiB
		TotalUnits:      1024,
		BootDangerStart: 0,
		BootDangerEnd:   10,
		EGUnitStart:     11,
		EGUnitEnd:       715,
		TailDangerStart: 716,
		TailDangerEnd:   1023,
		Pad4096:         true,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
	{
		Name:            "Z6III",
		Disc:            0x04,
		LoadAddr:        LoadAddrDefault,
		CardSlot:        "CFexpress (slot 1)",
		EntryChord:      "ISO + AF-ON + Shutter full",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x20000, // 128 KiB
		TotalUnits:      1024,
		BootDangerStart: 0,
		BootDangerEnd:   10,
		EGUnitStart:     11,
		EGUnitEnd:       715,
		TailDangerStart: 716,
		TailDangerEnd:   1023,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
	{
		Name:            "Zf",
		Disc:            0x03,
		LoadAddr:        LoadAddrDefault,
		CardSlot:        "SD (slot 1)",
		EntryChord:      "i + Delete + OK",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x10000, // 64 KiB
		TotalUnits:      2048,
		BootDangerStart: 0,
		BootDangerEnd:   21,
		EGUnitStart:     22,
		EGUnitEnd:       1431,
		TailDangerStart: 1432,
		TailDangerEnd:   2047,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
	{
		Name:            "Z5II",
		Disc:            0x07,
		LoadAddr:        LoadAddrDefault,
		CardSlot:        "SD slot 2",
		EntryChord:      "Monitor-mode (M) + AF-ON + Shutter full",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x10000, // 64 KiB
		TotalUnits:      2048,
		BootDangerStart: 0,
		BootDangerEnd:   21,
		EGUnitStart:     22,
		EGUnitEnd:       1431,
		TailDangerStart: 1432,
		TailDangerEnd:   2047,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
	{
		Name:            "Z50II",
		Disc:            0x05,
		LoadAddr:        LoadAddrDefault,
		CardSlot:        "SD (single)",
		EntryChord:      "Picture Control + AE-AF lock + Shutter full",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x10000, // 64 KiB
		TotalUnits:      2048,
		BootDangerStart: 0,
		BootDangerEnd:   21,
		EGUnitStart:     22,
		EGUnitEnd:       1431,
		TailDangerStart: 1432,
		TailDangerEnd:   2047,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
	{
		Name:            "ZR",
		Disc:            0x06,
		LoadAddr:        LoadAddrZR,
		CardSlot:        "CFexpress only",
		EntryChord:      "Fn1 (top) + Front REC + Playback",
		NORSize:         NORSize128MiB,
		NORUnitSize:     0x20000, // 128 KiB
		TotalUnits:      1024,
		BootDangerStart: 0,
		BootDangerEnd:   10,
		EGUnitStart:     11,
		EGUnitEnd:       799,
		TailDangerStart: 800,
		TailDangerEnd:   1023,
		NANDBlocks:      NANDTotalBlocks,
		NANDPagesPerBlk: NANDPagesPerBlock,
	},
}

func normalizeModelName(name string) string {
	s := strings.ToUpper(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

// ModelByName finds an EXPEED 7 model specification by name (case-insensitive,
// ignoring spaces, hyphens, and underscores).
func ModelByName(name string) (ModelSpec, bool) {
	want := normalizeModelName(name)
	for _, m := range Models {
		if normalizeModelName(m.Name) == want {
			return m, true
		}
	}
	return ModelSpec{}, false
}

// ModelByDisc finds an EXPEED 7 model specification by its SAPP header
// discriminator byte (0x01..0x07).
func ModelByDisc(disc uint8) (ModelSpec, bool) {
	for _, m := range Models {
		if m.Disc == disc {
			return m, true
		}
	}
	return ModelSpec{}, false
}

// BootEndOffset returns the exclusive byte offset where BootFW ends (0x160000).
func (m ModelSpec) BootEndOffset() uint32 {
	return (m.BootDangerEnd + 1) * m.NORUnitSize
}

// EGStartOffset returns the byte offset where the writable EG window begins.
func (m ModelSpec) EGStartOffset() uint32 {
	return m.EGUnitStart * m.NORUnitSize
}

// EGEndOffset returns the exclusive byte offset where the writable EG window ends.
func (m ModelSpec) EGEndOffset() uint32 {
	return (m.EGUnitEnd + 1) * m.NORUnitSize
}

// EGWindowBytes returns the maximum byte capacity of the writable EG window.
func (m ModelSpec) EGWindowBytes() uint32 {
	return m.EGEndOffset() - m.EGStartOffset()
}

// TailStartOffset returns the byte offset where the calibration tail danger region begins.
func (m ModelSpec) TailStartOffset() uint32 {
	return m.TailDangerStart * m.NORUnitSize
}

// IsValidUnit reports whether unit is within [0, TotalUnits).
func (m ModelSpec) IsValidUnit(unit uint32) bool {
	return unit < m.TotalUnits
}

// IsBootDangerUnit reports whether unit lies in the protected BootFW range.
func (m ModelSpec) IsBootDangerUnit(unit uint32) bool {
	return unit >= m.BootDangerStart && unit <= m.BootDangerEnd
}

// IsTailDangerUnit reports whether unit lies in the calibration tail danger range.
func (m ModelSpec) IsTailDangerUnit(unit uint32) bool {
	return unit >= m.TailDangerStart && unit <= m.TailDangerEnd
}

// IsWritableEGUnit reports whether unit lies in the ordinary writable EG window.
func (m ModelSpec) IsWritableEGUnit(unit uint32) bool {
	return unit >= m.EGUnitStart && unit <= m.EGUnitEnd
}

// IsBootDangerUnit looks up modelName and checks whether unit is a BootFW danger unit.
func IsBootDangerUnit(modelName string, unit uint32) bool {
	m, ok := ModelByName(modelName)
	return ok && m.IsBootDangerUnit(unit)
}

// IsTailDangerUnit looks up modelName and checks whether unit is a calibration tail danger unit.
func IsTailDangerUnit(modelName string, unit uint32) bool {
	m, ok := ModelByName(modelName)
	return ok && m.IsTailDangerUnit(unit)
}

// IsWritableEGUnit looks up modelName and checks whether unit is inside the writable EG window.
func IsWritableEGUnit(modelName string, unit uint32) bool {
	m, ok := ModelByName(modelName)
	return ok && m.IsWritableEGUnit(unit)
}
