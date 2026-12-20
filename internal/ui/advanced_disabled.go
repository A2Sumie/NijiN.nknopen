//go:build !(full || service_mod)

package ui

import "nknopen/internal/i18n"

func mainMenuSummary() string {
	return i18n.T("tui.menu.main_public")
}

func featuresMenuSummary() string {
	return i18n.T("tui.menu.features_public")
}

func (u *UI) pageMain() {
	for {
		u.say("%s", i18n.T("tui.main.title"))
		u.say("%s", i18n.T("tui.main.device_info"))
		u.say("%s", i18n.T("tui.main.versions"))
		u.say("%s", i18n.T("tui.main.error_logs"))
		u.say("%s", i18n.T("tui.main.sync_time"))
		u.say("%s", i18n.T("tui.main.blocked_resets"))
		u.say("%s", i18n.T("tui.main.reset_menu"))
		u.say("%s", i18n.T("tui.main.z8_nvram_reset"))
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask(i18n.T("tui.main.prompt")) {
		case "1":
			u.showDeviceInfo()
		case "2":
			u.showVersions()
		case "3":
			u.showErrorLogs()
		case "4":
			u.syncDateTime()
		case "5":
			u.exec(u.b.FactoryReset())
		case "6":
			u.exec(u.b.Refurbish())
		case "7":
			u.exec(u.b.Reboot())
		case "8":
			u.runResetMenu()
		case "9":
			u.runZ8NvramReset()
		case "0", "":
			return
		}
	}
}

func (u *UI) pageFeatures() {
	for {
		u.say("%s", i18n.T("tui.features.title"))
		u.say("%s", i18n.T("tui.features.read_serial"))
		u.say("%s", i18n.T("tui.features.cal_backup_digital"))
		u.say("%s", i18n.T("tui.features.cal_write_digital"))
		u.say("%s", i18n.T("tui.features.cal_backup_camera"))
		u.say("%s", i18n.T("tui.features.cal_write_camera"))
		u.say("%s", i18n.T("tui.features.shipment_write"))
		u.say("%s", i18n.T("tui.features.ref_body_flag"))
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask(i18n.T("tui.features.prompt")) {
		case "1":
			u.exec(u.b.ReadSerial())
		case "2":
			u.exec(u.b.CalBackupDigital())
		case "3":
			u.exec(u.b.CalWriteDigital(map[string][]byte{}))
		case "4":
			u.exec(u.b.CalBackupCamera())
		case "5":
			u.exec(u.b.CalWriteCamera(map[string][]byte{}))
		case "6":
			target := u.ask(i18n.T("tui.features.target_prompt"))
			if target != "" {
				u.exec(u.b.ShipmentWrite(target))
			}
		case "7":
			on := u.ask(i18n.T("tui.features.ref_body_prompt")) == "y"
			u.exec(u.b.SetReferenceBodyFlag(on))
		case "0", "":
			return
		}
	}
}

func (u *UI) pageDeveloper() {
	for {
		u.say(i18n.T("tui.dev.title"), u.maintOpen)
		u.say("%s", i18n.T("tui.dev.temp"))
		u.say("%s", i18n.T("tui.dev.error_log"))
		u.say("%s", i18n.T("tui.dev.version_rec"))
		u.say("%s", i18n.T("tui.dev.shutter_total"))
		u.say("%s", i18n.T("tui.dev.reset_custom"))
		u.say("%s", i18n.T("tui.dev.raw_console"))
		u.say("%s", i18n.T("tui.dev.block_codes"))
		u.say("%s", i18n.T("tui.dev.toggle_maint"))
		u.say("%s", i18n.T("tui.common.back"))
		switch u.ask(i18n.T("tui.dev.prompt")) {
		case "1":
			u.readTemperature()
		case "2":
			u.exec(u.b.ErrorLog("Accident"))
		case "3":
			u.readVersionRecord()
		case "4":
			u.readShutterTotal()
		case "5":
			u.exec(u.b.ResetKind("CustomSettings"))
		case "6":
			u.pageRawConsole()
		case "7":
			u.runBlockCodeMenu()
		case "8":
			u.toggleMaint()
		case "0", "":
			return
		}
	}
}
