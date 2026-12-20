// SPDX-License-Identifier: Apache-2.0
// Package cmds — Z8 v3.12 wireless regulatory code (RID 0x4C[1] / 0xF005 / 0xF006)
// metadata and lossless write builder (available in both public and full editions).
package cmds

import (
	"fmt"

	"nknopen/internal/propkey"
)

const (
	Z8MaxWirelessCode      uint8  = 0x35
	Z8WirelessRejectMask32 uint32 = 0x1c003801
)

// Z8WirelessProfile holds the Z8 v3.12 sec4 LaIfCtrl (0x425738) + cyfmac43455-sdio.clm_blob
// radio regulatory parameters mapped from RID 0x4C word1 (wireless code 0x01..0x35).
type Z8WirelessProfile struct {
	Code    uint8
	CLMRev  uint8  // "XT/<rev>" inside cyfmac43455-sdio.clm_blob (80..98, skipping 88)
	Band2G  string // "1-13" or "1-11"
	Band5G  string // permitted 5 GHz channel ranges, or "NONE"
	MaxBW5G uint8  // 20, 40, or 80 MHz (from LaIfCtrl bw_cap 1/3/7)
	Hint    string // concise factual tag when standard domain is unambiguous
}

func (p Z8WirelessProfile) Summary() string {
	s := fmt.Sprintf("XT/%d 2.4G=%s 5G=%s BW=%dMHz", p.CLMRev, p.Band2G, p.Band5G, p.MaxBW5G)
	if p.Hint != "" {
		s += " [" + p.Hint + "]"
	}
	return s
}

// Z8WirelessProfiles lists all 47 valid Z8 v3.12 RID 0x4C word1 wireless codes in order.
var Z8WirelessProfiles = []Z8WirelessProfile{
	{0x01, 80, "1-13", "36-140", 20, ""},
	{0x02, 80, "1-13", "36-140", 40, ""},
	{0x03, 80, "1-13", "36-140", 80, "JP/EU"},
	{0x04, 80, "1-13", "36-140", 20, ""},
	{0x05, 81, "1-13", "36-140,149-165", 40, ""},
	{0x06, 81, "1-13", "36-140,149-165", 80, "Full 5G"},
	{0x07, 82, "1-11", "NONE", 20, "2.4G only"},
	{0x08, 83, "1-11", "36-64", 20, ""},
	{0x09, 83, "1-11", "36-64", 40, ""},
	{0x0a, 83, "1-11", "36-64", 80, ""},
	{0x0e, 84, "1-11", "149-161", 20, ""},
	{0x0f, 84, "1-11", "149-161", 40, ""},
	{0x10, 84, "1-11", "149-161", 80, ""},
	{0x11, 85, "1-11", "36-132,149-161", 20, ""},
	{0x12, 85, "1-11", "36-132,149-161", 40, ""},
	{0x13, 85, "1-11", "36-132,149-161", 80, ""},
	{0x14, 86, "1-11", "36-116,132-140,149-165", 20, ""},
	{0x15, 86, "1-11", "36-116,132-140,149-165", 40, ""},
	{0x16, 86, "1-11", "36-116,132-140,149-165", 80, "US/FCC"},
	{0x17, 89, "1-11", "36-64,149-161", 20, ""},
	{0x18, 89, "1-11", "36-64,149-161", 40, ""},
	{0x19, 87, "1-13", "36-64,149-165", 80, "CN/SRRC"},
	{0x1d, 90, "1-11", "36-48,100-116,132-140,149-165", 20, ""},
	{0x1e, 90, "1-11", "36-48,100-116,132-140,149-165", 40, ""},
	{0x1f, 90, "1-11", "36-48,100-116,132-140,149-165", 80, ""},
	{0x20, 91, "1-11", "52-116,132-140,149-165", 20, ""},
	{0x21, 91, "1-11", "52-116,132-140,149-165", 40, ""},
	{0x22, 91, "1-11", "52-116,132-140,149-165", 80, ""},
	{0x23, 92, "1-11", "100-116,132-140,149-165", 20, ""},
	{0x24, 92, "1-11", "100-116,132-140,149-165", 40, ""},
	{0x25, 92, "1-11", "100-116,132-140,149-165", 80, ""},
	{0x26, 93, "1-11", "36-48,149-161", 20, ""},
	{0x27, 93, "1-11", "36-48,149-161", 40, ""},
	{0x28, 94, "1-11", "52-64,149-161", 20, ""},
	{0x29, 94, "1-11", "52-64,149-161", 40, ""},
	{0x2a, 95, "1-11", "52-64", 20, ""},
	{0x2b, 95, "1-11", "52-64", 40, ""},
	{0x2c, 95, "1-11", "52-64", 80, ""},
	{0x2d, 96, "1-11", "36-48", 20, ""},
	{0x2e, 96, "1-11", "36-48", 40, ""},
	{0x2f, 96, "1-11", "36-48", 80, ""},
	{0x30, 97, "1-13", "52-140,149-165", 20, ""},
	{0x31, 97, "1-13", "52-140,149-165", 40, ""},
	{0x32, 97, "1-13", "52-140,149-165", 80, ""},
	{0x33, 98, "1-13", "100-140,149-165", 20, ""},
	{0x34, 98, "1-13", "100-140,149-165", 40, ""},
	{0x35, 98, "1-13", "100-140,149-165", 80, ""},
}

// LookupZ8WirelessProfile returns the firmware-verified radio profile for code.
func LookupZ8WirelessProfile(code uint8) (Z8WirelessProfile, bool) {
	for _, p := range Z8WirelessProfiles {
		if p.Code == code {
			return p, true
		}
	}
	return Z8WirelessProfile{}, false
}

// ValidZ8WirelessCode checks Z8 v3.12 0x40d6b76c / 0x40d6b938 validity rules.
func ValidZ8WirelessCode(code uint8) bool {
	if code == 0 || code > Z8MaxWirelessCode {
		return false
	}
	if code < 32 && ((Z8WirelessRejectMask32>>code)&1) != 0 {
		return false
	}
	return true
}

// Z8ReadWirelessCode reads RID 0x4C via 0x94ff/0xf006 (byte[1] holds wireless regulatory code).
func (b *Builder) Z8ReadWirelessCode() Command {
	c := b.MemRead(0xf006, 0, 0, 0)
	c.Name = "z8.read_wireless"
	c.Desc = "Z8 Read Wireless Regulatory Code (0x94ff/0xf006 RID 0x4C[1])"
	c.Grade = "A"
	c.Anchor = "Z8 0x407feff0 / 0x40d6b9c4"
	return c
}

// Z8WriteWirelessOnly writes ONLY RID 0x4C word1 (wireless regulatory code) via 0x94fe/0xf005.
// Z8 0x407fef5c reads p2=wireless, calls 0x40d6b76c to flush 8B RID 0x4C directly to SNOR,
// and leaves RID 0x08 user settings untouched.
func (b *Builder) Z8WriteWirelessOnly(wireless uint8) Command {
	payload := []byte{wireless}
	params := []uint32{0xf005, uint32(wireless), 0, 0, 0}
	desc := fmt.Sprintf("Z8 Write Wireless Regulatory Code=0x%02x (0x94fe/0xf005; lossless SNOR commit, keeps RID 0x08)", wireless)
	if prof, ok := LookupZ8WirelessProfile(wireless); ok {
		desc = fmt.Sprintf("Z8 Write Wireless Regulatory Code=0x%02x (%s) via 0x94fe/0xf005 (lossless, keeps RID 0x08)", wireless, prof.Summary())
	}
	c := b.fromCard("z8.write_wireless", desc, 0x94fe, 0xf005, params, payload, true)
	c.Msg = propkey.DataToWrite(0x94fe, payload, params...)
	c.Grade = "A"
	c.Anchor = "Z8 0x407fef5c / 0x40d6b76c"
	if !ValidZ8WirelessCode(wireless) {
		return reject(c, fmt.Sprintf("wireless regulatory code 0x%02x rejected by 0x40d6b76c mask 0x1c003801", wireless))
	}
	return c
}
