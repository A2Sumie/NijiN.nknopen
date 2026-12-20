//go:build !(full || service_mod)

package cmds

import (
	"nknopen/internal/opcode"
	"nknopen/internal/propkey"
	"nknopen/internal/ptp"
)

const AdvancedServiceEnabled = false

func scrubRestricted(c Command) Command {
	c.Danger = true
	c.Refused = true
	c.RefuseReason = UnsupportedCommandReason
	c.Wire = ptp.Container{}
	c.Msg = propkey.Message{}
	c.Data = nil
	return c
}

func touchesRID08Off10(off, paramLen uint32, dataLen int) bool {
	if off == 0x10 {
		return true
	}
	span := uint64(paramLen)
	if uint64(dataLen) > span {
		span = uint64(dataLen)
	}
	if span == 0 {
		return false
	}
	return uint64(off) <= 0x10 && uint64(off)+span > 0x10
}

func guardRestrictedMemWrite(areaID uint32, c Command) Command {
	switch areaID {
	case 0xf004, 0xf047, 0xf048, 0xf049:
		return scrubRestricted(c)
	case 0xf026:
		if len(c.Wire.Params) > 1 && c.Wire.Params[1] < 0x10 {
			return scrubRestricted(c)
		}
	case 0xf02e:
		if len(c.Wire.Params) > 2 && touchesRID08Off10(c.Wire.Params[1], c.Wire.Params[2], len(c.Data)) {
			return scrubRestricted(c)
		}
	}
	return c
}

func guardRestrictedMemCtrl(ctrl uint32, c Command) Command {
	if ctrl == opcode.SubcodeErrLogClear || ctrl == opcode.SubcodeAssertLogClear {
		return scrubRestricted(c)
	}
	return c
}

func guardRestrictedRaw(c Command) Command {
	code := c.Wire.Code
	var p0, p1, p2 uint32
	if len(c.Wire.Params) > 0 {
		p0 = c.Wire.Params[0]
	}
	if len(c.Wire.Params) > 1 {
		p1 = c.Wire.Params[1]
	}
	if len(c.Wire.Params) > 2 {
		p2 = c.Wire.Params[2]
	}
	switch {
	case code == 0xfd80 || code == 0xfdc1:
		return scrubRestricted(c)
	case code == 0x94fd && (p0 == opcode.SubcodeErrLogClear || p0 == opcode.SubcodeAssertLogClear):
		return scrubRestricted(c)
	case code == 0x94fe && p0 == 0xf004:
		if !isAllowedPublicZ8RegionWrite(c.Wire.Params, c.Data) {
			return scrubRestricted(c)
		}
	case code == 0x94fe && (p0 == 0xf047 || p0 == 0xf048 || p0 == 0xf049):
		return scrubRestricted(c)
	case code == 0x94fe && p0 == 0xf026 && p1 < 0x10:
		return scrubRestricted(c)
	case code == 0x94fe && p0 == 0xf02e && touchesRID08Off10(p1, p2, len(c.Data)):
		return scrubRestricted(c)
	}
	return c
}
