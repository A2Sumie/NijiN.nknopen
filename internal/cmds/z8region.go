// SPDX-License-Identifier: Apache-2.0
// Package cmds — Nikon Z8 v3.12 public JP <-> CN destination region switcher
// (RID 0x4C[0] via 0x94FF/0xF006 and 0x94FE/0xF004).
//
// Policy: public builds permit switching strictly between Japan (0x00) and
// China PRC (0x09) destination codes while preserving valid wireless regulatory
// codes (or explicitly applying a valid wireless code). All other destination
// codes and all restricted service operations remain blocked in public builds.
package cmds

import (
	"fmt"
	"strings"

	"nknopen/internal/propkey"
)

// Verified Z8 v3.12 RID 0x4C[0] destination codes permitted in public builds,
// alongside their factory default RID 0x4C[1] wireless regulatory codes.
const (
	Z8DestJP            uint8 = 0x00 // Japan (JP)
	Z8DestCN            uint8 = 0x09 // China PRC (CN)
	Z8DefaultWirelessJP uint8 = 0x03 // XT/80 2.4G=1-13 5G=36-140 80MHz [JP/EU]
	Z8DefaultWirelessCN uint8 = 0x19 // XT/87 2.4G=1-13 5G=36-64,149-165 80MHz [CN/SRRC]
)

// Z8PublicDestinationNames maps the two public-switchable Z8 destination codes
// (RID 0x4C[0]) to human-readable market names.
var Z8PublicDestinationNames = map[uint8]string{
	Z8DestJP: "Japan (JP)",
	Z8DestCN: "China PRC (CN)",
}

// ValidZ8PublicDestination reports whether dest is one of the two destination
// codes allowed in public builds: JP (0x00) or CN (0x09).
func ValidZ8PublicDestination(dest uint8) bool {
	return dest == Z8DestJP || dest == Z8DestCN
}

// Z8PublicDestinationShort returns "JP" for 0x00, "CN" for 0x09, or "0xXX" otherwise.
func Z8PublicDestinationShort(dest uint8) string {
	switch dest {
	case Z8DestJP:
		return "JP"
	case Z8DestCN:
		return "CN"
	default:
		return fmt.Sprintf("0x%02x", dest)
	}
}

// Z8PublicDestinationDefaultWireless returns the factory default wireless
// regulatory code for JP (0x03) or CN (0x19).
func Z8PublicDestinationDefaultWireless(dest uint8) (uint8, bool) {
	switch dest {
	case Z8DestJP:
		return Z8DefaultWirelessJP, true
	case Z8DestCN:
		return Z8DefaultWirelessCN, true
	default:
		return 0, false
	}
}

// ParseZ8PublicDestination parses strictly JP (0x00) or CN (0x09).
// Any other region name or code is rejected.
func ParseZ8PublicDestination(s string) (uint8, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "JP", "JAPAN", "J", "0", "0X00":
		return Z8DestJP, true
	case "CN", "CHINA", "PRC", "9", "0X09":
		return Z8DestCN, true
	default:
		return 0, false
	}
}

// isAllowedPublicZ8RegionWrite enforces the exact wire shape permitted for
// 0x94FE/0xF004 in public builds:
//   - params == [0xf004, 4, 0, 0, 0] (p2=4, p3=0 keeps normal "Z_8" model string)
//   - data   == [dest, wireless, 0x00, 0x00] where dest in {0x00, 0x09} and
//     wireless passes Z8 0x40d6b938 validation (reject mask 0x1c003801).
func isAllowedPublicZ8RegionWrite(params []uint32, data []byte) bool {
	if len(params) != 5 {
		return false
	}
	if params[0] != 0xf004 || params[1] != 4 || params[2] != 0 || params[3] != 0 || params[4] != 0 {
		return false
	}
	if len(data) != 4 {
		return false
	}
	if !ValidZ8PublicDestination(data[0]) || !ValidZ8WirelessCode(data[1]) {
		return false
	}
	return data[2] == 0 && data[3] == 0
}

// Z8ReadRegion reads RID 0x4C ([dest_u8, wireless_u8, ...]) via 0x94FF/0xF006.
func (b *Builder) Z8ReadRegion() Command {
	c := b.MemRead(0xf006, 0, 0, 0)
	c.Name = "z8.read_region"
	c.Desc = "Z8 Read Destination & Wireless Region (0x94ff/0xf006 RID 0x4C)"
	c.Grade = "A"
	c.Anchor = "Z8 0x407feff0"
	return c
}

// Z8WritePublicRegion switches Z8 RID 0x4C destination strictly between JP (0x00)
// and CN (0x09) via 0x94FE/0xF004 with verified params [0xf004, 4, 0, 0, 0]
// (p3=0 preserves normal "Z_8" identity).
//
// Note: 0x407fed60 synchronously flushes RID 0x4C to SNOR and resets RID 0x08
// user settings to factory defaults.
func (b *Builder) Z8WritePublicRegion(dest, wireless uint8) Command {
	payload := []byte{dest, wireless, 0x00, 0x00}
	params := []uint32{0xf004, 4, 0, 0, 0}
	desc := fmt.Sprintf("Z8 Switch Destination Region -> %s (0x%02x), Wireless=0x%02x (0x94fe/0xf004 p3=0; AUTO-FLUSHES SNOR & RESETS RID 0x08 user settings)",
		Z8PublicDestinationShort(dest), dest, wireless)
	if prof, ok := LookupZ8WirelessProfile(wireless); ok {
		desc = fmt.Sprintf("Z8 Switch Destination Region -> %s (0x%02x), Wireless=0x%02x (%s) via 0x94fe/0xf004 p3=0 (AUTO-FLUSHES SNOR & RESETS RID 0x08 user settings)",
			Z8PublicDestinationShort(dest), dest, wireless, prof.Summary())
	}
	c := b.fromCard("z8.write_region_public", desc, 0x94fe, 0xf004, params, payload, true)
	c.Msg = propkey.DataToWrite(0x94fe, payload, params...)
	c.Grade = "A"
	c.Anchor = "Z8 0x407fed60 / 0x40d6b8fc"
	if !ValidZ8PublicDestination(dest) {
		return reject(c, fmt.Sprintf("destination code 0x%02x is not allowed in public build (only JP=0x00 and CN=0x09 are permitted)", dest))
	}
	if !ValidZ8WirelessCode(wireless) {
		return reject(c, fmt.Sprintf("wireless regulatory code 0x%02x rejected by 0x40d6b938 mask 0x1c003801", wireless))
	}
	return c
}
