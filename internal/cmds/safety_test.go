package cmds

import (
	"strings"
	"testing"
	"time"
)

func TestDateTimeWritesRequireConfirmation(t *testing.T) {
	b := &Builder{}
	now := time.Date(2026, 10, 25, 4, 30, 0, 0, time.UTC)
	for _, c := range []Command{b.SetDateTime(now), b.DateTimeSpecial(now)} {
		if !c.Danger {
			t.Fatalf("%s bypasses the dangerous-operation confirmation gate", c.Name)
		}
	}
}

func TestCalibrationArchiveFlowsDoNotSendPlaceholderCommands(t *testing.T) {
	b := &Builder{}
	completeDigital := map[string][]byte{}
	for _, name := range []string{"IcuFrom1.bin", "IcuFrom2.bin", "IcuMDT.bin", "IcuEeprom.bin",
		"IcuSIS.bin", "Adjust_Info.bin", "SZ_Info.bin", "Maker_Option.bin",
		"Model_Information.bin", "Process_Information.bin"} {
		completeDigital[name] = []byte{1}
	}
	completeCamera := map[string][]byte{"CamEeprom.bin": {1}, "CamFrom.bin": {2}, "CamAfFrom.bin": {3}}
	for _, c := range []Command{
		b.CalBackupDigital(), b.CalBackupCamera(),
		b.CalWriteDigital(nil), b.CalWriteCamera(nil),
		b.CalWriteDigital(completeDigital), b.CalWriteCamera(completeCamera),
	} {
		if c.Blocked() == "" || !strings.Contains(c.Blocked(), "尚未实现") {
			t.Fatalf("%s can send a placeholder archive flow: %q", c.Name, c.Blocked())
		}
	}
}
