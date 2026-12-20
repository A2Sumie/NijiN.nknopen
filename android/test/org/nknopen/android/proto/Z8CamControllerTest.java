// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Standalone host JVM test suite for Z8CamController:
 * CLI command builders, validation guards, JSON status parser,
 * 0x9428 LiveView metadata parser (JSON + CLI summary fallback),
 * CLI binary discovery, simulator round-trip, and zero-emoji check.
 */
public final class Z8CamControllerTest {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        int n = runAll();
        System.out.println("ALL Z8CamController HOST JVM TESTS PASSED (" + n + " suites)");
    }

    public static int runAll() throws Exception {
        passed = 0;
        testStatusAndAfCommandBuilders();
        testShootAndBurstCommandBuilders();
        testQuickSetCommandBuilderAndValidation();
        testLiveViewCommandBuilders();
        testStatusJsonParserAndDisplays();
        testLiveViewMetaJsonAndCliLineParser();
        testRegionCommandBuildersAndJsonParser();
        testUsbPrioLensPatchBinAndCardStageCommands();
        testBinaryDiscoverySimStateAndZeroEmoji();
        return passed;
    }

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("ASSERTION FAILED: " + msg);
        }
    }

    private static void checkEquals(Object expected, Object actual, String msg) {
        if ((expected == null && actual != null) || (expected != null && !expected.equals(actual))) {
            throw new AssertionError("ASSERTION FAILED: " + msg + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private interface ThrowingAction {
        void run() throws Exception;
    }

    private static void assertThrowsIllegalArg(ThrowingAction action, String msg) {
        boolean threw = false;
        try {
            action.run();
        } catch (IllegalArgumentException e) {
            threw = true;
        } catch (Exception e) {
            throw new AssertionError(msg + ": unexpected exception " + e, e);
        }
        check(threw, msg);
    }

    private static void testStatusAndAfCommandBuilders() {
        Z8CamController.CommandSpec stPtpip = Z8CamController.buildStatusCommand(
                "/data/local/tmp/nknopen", "ptpip", "192.168.1.1:15740", true, "zh-CN");
        checkEquals(Arrays.asList(
                "/data/local/tmp/nknopen", "--transport", "ptpip",
                "--ptpip-addr", "192.168.1.1:15740",
                "--lang", "zh-CN",
                "z8", "cam", "status", "--host-mode", "--json"),
                stPtpip.argv, "status ptpip + host-mode argv");

        Z8CamController.CommandSpec stUsb = Z8CamController.buildStatusCommand(
                "", "usb", "192.168.1.1:15740", false, "en");
        checkEquals(Arrays.asList(
                "nknopen", "--transport", "usb", "--lang", "en",
                "z8", "cam", "status", "--json"),
                stUsb.argv, "status usb omits ptpip-addr and defaults binary");

        Z8CamController.CommandSpec af = Z8CamController.buildAfDriveCommand(
                "/bin/nknopen", "sim", "", true, "");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "sim",
                "z8", "cam", "af", "--host-mode", "--drive"),
                af.argv, "af drive argv");

        assertThrowsIllegalArg(
                () -> Z8CamController.buildStatusCommand("nknopen", "bluetooth", "", false, ""),
                "unsupported transport rejected");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testStatusAndAfCommandBuilders");
    }

    private static void testShootAndBurstCommandBuilders() {
        // Single shot to card with AF: global --yes MUST precede z8
        Z8CamController.CommandSpec shootCard = Z8CamController.buildShootCommand(
                "/bin/nknopen", "usb", "", "card", true, false, "/ignored.nef", "en");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "usb", "--lang", "en", "--yes",
                "z8", "cam", "shoot", "--media", "card", "--af"),
                shootCard.argv, "shoot card + --af argv");
        check(shootCard.argv.indexOf("--yes") < shootCard.argv.indexOf("z8"),
                "global --yes precedes z8 subcommand");

        // Single shot to SDRAM with --out
        Z8CamController.CommandSpec shootSdram = Z8CamController.buildShootCommand(
                "/bin/nknopen", "ptpip", "10.0.0.1:15740", "sdram", false, true, "/cache/shot.nef", "");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "ptpip", "--ptpip-addr", "10.0.0.1:15740", "--yes",
                "z8", "cam", "shoot", "--host-mode", "--media", "sdram", "--out", "/cache/shot.nef"),
                shootSdram.argv, "shoot sdram + --out argv");

        assertThrowsIllegalArg(
                () -> Z8CamController.buildShootCommand("nknopen", "sim", "", "usb", false, false, "", ""),
                "invalid shoot media rejected");

        // Continuous burst with drive + duration + grip + sdram out-dir
        Z8CamController.CommandSpec burst = Z8CamController.buildBurstCommand(
                "/bin/nknopen", "sim", "", "c30", 1500, "sdram", true, true, "/cache/burst", "en");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "sim", "--lang", "en", "--yes",
                "z8", "cam", "burst", "--host-mode", "--drive", "C30",
                "--duration-ms", "1500", "--media", "sdram", "--grip", "--out-dir", "/cache/burst"),
                burst.argv, "burst C30 canonicalized + grip + out-dir argv");
        check(burst.argv.indexOf("--yes") < burst.argv.indexOf("z8"),
                "burst --yes precedes z8");

        // Duration validation
        checkEquals(100, Z8CamController.parseBurstDurationMs("100"), "min burst duration");
        checkEquals(30000, Z8CamController.parseBurstDurationMs(" 30000 "), "max burst duration");
        checkEquals(-1, Z8CamController.parseBurstDurationMs("99"), "below min duration rejected");
        checkEquals(-1, Z8CamController.parseBurstDurationMs("30001"), "above max duration rejected");
        checkEquals(-1, Z8CamController.parseBurstDurationMs("abc"), "non-numeric duration rejected");

        assertThrowsIllegalArg(
                () -> Z8CamController.buildBurstCommand("nknopen", "sim", "", "CH", 50, "card", false, false, "", ""),
                "burst < 100ms rejected");
        assertThrowsIllegalArg(
                () -> Z8CamController.buildBurstCommand("nknopen", "sim", "", "S", 1000, "card", false, false, "", ""),
                "burst drive S rejected");
        assertThrowsIllegalArg(
                () -> Z8CamController.buildBurstCommand("nknopen", "sim", "", "C999", 1000, "card", false, false, "", ""),
                "burst drive C999 rejected");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testShootAndBurstCommandBuilders");
    }

    private static void testQuickSetCommandBuilderAndValidation() {
        // Core Quick Settings combination: VR + AF Mode + Drive + Subject
        Z8CamController.SetOptions quick = new Z8CamController.SetOptions();
        quick.vr = "SPORT";
        quick.afMode = "AF-C";
        quick.drive = "c60";
        quick.subject = "Birds";
        Z8CamController.CommandSpec quickSpec = Z8CamController.buildSetCommand(
                "/bin/nknopen", "ptpip", "192.168.1.1:15740", quick, "en");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "ptpip", "--ptpip-addr", "192.168.1.1:15740", "--lang", "en",
                "z8", "cam", "set",
                "--vr", "sport", "--af-mode", "af-c", "--drive", "C60", "--subject", "birds"),
                quickSpec.argv, "quick set canonical flags");

        // Full set including exposure & AF area
        Z8CamController.SetOptions full = new Z8CamController.SetOptions();
        full.hostMode = true;
        full.mode = "m";
        full.iso = "800";
        full.shutter = "1/2000";
        full.aperture = "2.8";
        full.vr = "normal";
        full.afMode = "af-s";
        full.afArea = "3D";
        full.drive = "C120";
        full.subject = "airplanes";
        Z8CamController.CommandSpec fullSpec = Z8CamController.buildSetCommand(
                "nknopen", "usb", "", full, "");
        checkEquals(Arrays.asList(
                "nknopen", "--transport", "usb",
                "z8", "cam", "set", "--host-mode",
                "--mode", "M", "--iso", "800", "--shutter", "1/2000", "--aperture", "2.8",
                "--vr", "normal", "--af-mode", "af-s", "--af-area", "3d",
                "--drive", "C120", "--subject", "airplanes"),
                fullSpec.argv, "full set argv");

        // Validation rejections
        assertThrowsIllegalArg(
                () -> Z8CamController.buildSetCommand("nknopen", "sim", "", new Z8CamController.SetOptions(), ""),
                "empty SetOptions rejected");

        Z8CamController.SetOptions badVr = new Z8CamController.SetOptions();
        badVr.vr = "turbo";
        assertThrowsIllegalArg(() -> Z8CamController.buildSetCommand("nknopen", "sim", "", badVr, ""),
                "invalid vr rejected");

        Z8CamController.SetOptions badSubject = new Z8CamController.SetOptions();
        badSubject.subject = "alien";
        assertThrowsIllegalArg(() -> Z8CamController.buildSetCommand("nknopen", "sim", "", badSubject, ""),
                "invalid subject rejected");

        Z8CamController.SetOptions badIso = new Z8CamController.SetOptions();
        badIso.iso = "16";
        assertThrowsIllegalArg(() -> Z8CamController.buildSetCommand("nknopen", "sim", "", badIso, ""),
                "out-of-range iso rejected");

        Z8CamController.SetOptions badDrive = new Z8CamController.SetOptions();
        badDrive.drive = "C999";
        assertThrowsIllegalArg(() -> Z8CamController.buildSetCommand("nknopen", "sim", "", badDrive, ""),
                "invalid drive rejected");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testQuickSetCommandBuilderAndValidation");
    }

    private static void testLiveViewCommandBuilders() {
        Z8CamController.CommandSpec start = Z8CamController.buildLiveViewStartCommand(
                "/bin/nknopen", "ptpip", "192.168.1.1:15740", "en");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "ptpip", "--ptpip-addr", "192.168.1.1:15740", "--lang", "en",
                "z8", "cam", "liveview", "--start"),
                start.argv, "liveview start argv");

        Z8CamController.CommandSpec stop = Z8CamController.buildLiveViewStopCommand(
                "/bin/nknopen", "usb", "", "");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "usb",
                "z8", "cam", "liveview", "--stop"),
                stop.argv, "liveview stop argv");

        Z8CamController.CommandSpec grab = Z8CamController.buildLiveViewGrabCommand(
                "/bin/nknopen", "sim", "", "/cache/lv.jpg", "/cache/lv.json", true, "zh-CN");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "sim", "--lang", "zh-CN",
                "z8", "cam", "liveview", "--frame", "/cache/lv.jpg",
                "--meta-json", "/cache/lv.json", "--no-auto-start"),
                grab.argv, "liveview grab argv");

        Z8CamController.CommandSpec grabMinimal = Z8CamController.buildLiveViewGrabCommand(
                "nknopen", "usb", "", "/cache/frame with space.jpg", "", false, "");
        checkEquals(Arrays.asList(
                "nknopen", "--transport", "usb",
                "z8", "cam", "liveview", "--frame", "/cache/frame with space.jpg"),
                grabMinimal.argv, "liveview grab minimal argv");
        check(grabMinimal.formatCommandLine().contains("\"/cache/frame with space.jpg\""),
                "command line formatting quotes paths with spaces");

        assertThrowsIllegalArg(
                () -> Z8CamController.buildLiveViewGrabCommand("nknopen", "sim", "", "   ", "", false, ""),
                "blank liveview frame path rejected");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testLiveViewCommandBuilders");
    }

    private static void testStatusJsonParserAndDisplays() {
        String noisyOutput = "connecting over ptpip...\n"
                + "{\n"
                + "  \"captured_at\": \"2026-12-10T02:15:00Z\",\n"
                + "  \"host_mode_enabled\": true,\n"
                + "  \"exposure_mode\": \"M\",\n"
                + "  \"iso\": 800,\n"
                + "  \"shutter\": \"1/2000\",\n"
                + "  \"aperture\": \"f/2.8\",\n"
                + "  \"exp_comp_millistops\": -333,\n"
                + "  \"exp_comp\": \"-0.33 EV (-333)\",\n"
                + "  \"wb\": \"Auto\",\n"
                + "  \"metering\": \"Matrix\",\n"
                + "  \"release_mode\": \"CH\",\n"
                + "  \"cl_fps\": 5,\n"
                + "  \"ch_fps\": 20,\n"
                + "  \"burst_number\": 1,\n"
                + "  \"compression\": \"RAW+JPEG\",\n"
                + "  \"raw_compression\": \"HE*\",\n"
                + "  \"focus_mode\": \"AF-C\",\n"
                + "  \"still_af_mode\": \"AF-C\",\n"
                + "  \"af_area\": \"3D-Tracking\",\n"
                + "  \"subject_detect\": \"Birds\",\n"
                + "  \"still_vr\": \"Sport\",\n"
                + "  \"mov_vr\": \"SameAsPhoto\",\n"
                + "  \"mov_evr\": \"Off\",\n"
                + "  \"lens_vr\": \"On\",\n"
                + "  \"synchro_vr\": \"SportSynchro\",\n"
                + "  \"focus_position\": 4096,\n"
                + "  \"read_errors\": {\"custom_note\": \"escaped } brace and \\\"quote\\\"\"}\n"
                + "}\n"
                + "done.\n";

        Z8CamController.CameraStatus st = Z8CamController.parseStatusJson(noisyOutput);
        check(st != null, "parsed noisy JSON status");
        checkEquals("2026-12-10T02:15:00Z", st.capturedAt, "captured_at");
        check(st.hostModeEnabled, "host_mode_enabled");
        checkEquals("M", st.exposureMode, "exposure_mode");
        checkEquals("1/2000", st.shutter, "shutter");
        checkEquals("f/2.8", st.aperture, "aperture");
        checkEquals(800, st.iso, "iso");
        checkEquals("800", st.isoDisplay(), "isoDisplay");
        checkEquals("-0.33 EV", st.evShortDisplay(), "evShortDisplay strips millistops suffix");
        checkEquals("CH (20fps)", st.driveDisplay(), "driveDisplay CH fps");
        checkEquals("AF-C / 3D-Tracking / Birds", st.afSummaryDisplay(), "afSummaryDisplay");
        checkEquals("Sport", st.stillVR, "still_vr");
        checkEquals("On", st.lensVR, "lens_vr");
        checkEquals("SportSynchro", st.synchroVR, "synchro_vr");
        checkEquals(4096, st.focusPosition, "focus_position");
        checkEquals(1, st.readErrorCount, "readErrorCount");
        checkEquals("escaped } brace and \"quote\"", st.readErrors.get("custom_note"), "escaped JSON value");

        // When subject is Off and CL drive is active
        String clJson = "{\"exposure_mode\":\"A\",\"iso\":0,\"release_mode\":\"CL\",\"cl_fps\":6,"
                + "\"focus_mode\":\"AF-S\",\"af_area\":\"Single\",\"subject_detect\":\"Off\",\"still_vr\":\"Off\"}";
        Z8CamController.CameraStatus clSt = Z8CamController.parseStatusJson(clJson);
        check(clSt != null, "parsed CL JSON");
        checkEquals("-", clSt.isoDisplay(), "zero ISO renders dash");
        checkEquals("CL (6fps)", clSt.driveDisplay(), "CL fps display");
        checkEquals("AF-S / Single", clSt.afSummaryDisplay(), "Off subject omitted from AF summary");

        // Invalid inputs return null cleanly
        check(Z8CamController.parseStatusJson(null) == null, "null returns null");
        check(Z8CamController.parseStatusJson("no json here") == null, "plain text returns null");
        check(Z8CamController.parseStatusJson("{\"unrelated\": 123}") == null, "unrelated JSON returns null");
        check(Z8CamController.parseStatusJson("{\"exposure_mode\":") == null, "truncated JSON returns null");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testStatusJsonParserAndDisplays");
    }

    private static void testLiveViewMetaJsonAndCliLineParser() {
        String nestedJson = "{\n"
                + "  \"captured_at\": \"2026-12-10T02:20:00Z\",\n"
                + "  \"out_file\": \"/cache/nknopen-lv-frame.jpg\",\n"
                + "  \"header\": {\n"
                + "    \"major_version\": 2,\n"
                + "    \"minor_version\": 1,\n"
                + "    \"header_size\": 1024,\n"
                + "    \"jpeg_size\": 65536,\n"
                + "    \"whole_display_width\": 1024,\n"
                + "    \"whole_display_height\": 680,\n"
                + "    \"jpeg_width\": 1024,\n"
                + "    \"jpeg_height\": 680,\n"
                + "    \"af_enabled\": 1,\n"
                + "    \"focus_driving\": 0,\n"
                + "    \"focus_judgement\": 1,\n"
                + "    \"box_count\": 2,\n"
                + "    \"subject_start_idx\": 1,\n"
                + "    \"active_pdaf_points\": 15,\n"
                + "    \"thermal_warning\": 0,\n"
                + "    \"roll_deg\": -0.75,\n"
                + "    \"jpeg_payload_bytes\": 65536,\n"
                + "    \"boxes\": [\n"
                + "      {\"index\": 0, \"width\": 120, \"height\": 90, \"center_x\": 512, \"center_y\": 340},\n"
                + "      {\"index\": 1, \"width\": 220, \"height\": 180, \"center_x\": 480, \"center_y\": 310}\n"
                + "    ]\n"
                + "  }\n"
                + "}\n";

        Z8CamController.LiveViewMeta meta = Z8CamController.parseLiveViewMetaJson(nestedJson);
        check(meta != null, "parsed nested LiveView meta JSON");
        checkEquals("2026-12-10T02:20:00Z", meta.capturedAt, "lv captured_at");
        checkEquals("/cache/nknopen-lv-frame.jpg", meta.outFile, "lv out_file");
        checkEquals(2, meta.majorVersion, "lv major_version");
        checkEquals(1, meta.minorVersion, "lv minor_version");
        checkEquals(1024, meta.wholeDisplayWidth, "lv whole_display_width");
        checkEquals(680, meta.wholeDisplayHeight, "lv whole_display_height");
        checkEquals(65536, meta.jpegPayloadBytes, "lv jpeg_payload_bytes");
        checkEquals(1, meta.focusJudgement, "lv focus_judgement");
        checkEquals(1, meta.subjectStartIdx, "lv subject_start_idx");
        checkEquals(15, meta.activePdafPoints, "lv active_pdaf_points");
        check(Math.abs(meta.rollDeg - (-0.75)) < 1e-6, "lv roll_deg");
        checkEquals(2, meta.boxes.size(), "lv boxes count");
        checkEquals(512, meta.boxes.get(0).centerX, "box 0 centerX");
        checkEquals(180, meta.boxes.get(1).height, "box 1 height");
        String sum = meta.formatSummary();
        check(sum.contains("v2.1") && sum.contains("1024x680") && sum.contains("64.0 KiB")
                && sum.contains("AF LOCK") && sum.contains("boxes=2") && sum.contains("PDAF=15"),
                "LiveView summary format: " + sum);

        // Flat header JSON also supported
        String flatJson = "{\"major_version\":2,\"minor_version\":1,\"jpeg_width\":640,\"jpeg_height\":424,"
                + "\"jpeg_payload_bytes\":24576,\"af_enabled\":1,\"focus_driving\":1,\"focus_judgement\":0,\"thermal_warning\":1}";
        Z8CamController.LiveViewMeta flat = Z8CamController.parseLiveViewMetaJson(flatJson);
        check(flat != null, "parsed flat LiveView header JSON");
        check(flat.formatSummary().contains("AF SEEK") && flat.formatSummary().contains("TEMP=1"),
                "flat LiveView summary includes AF SEEK and TEMP=1");

        // CLI stdout fallback line parser
        String cliOut = "=> 0x9428 LiveViewEx v2.1: hdr=1024B jpg=51200B (1024x680) disp=1024x680 "
                + "AF(en=1 drv=0 judge=1 boxes=3 pdaf=11) thermal=0 roll=1.50 deg -> /cache/lv.jpg\n";
        Z8CamController.LiveViewMeta fromCli = Z8CamController.parseLiveViewCliLine(cliOut);
        check(fromCli != null, "parsed LiveView CLI line");
        checkEquals(2, fromCli.majorVersion, "cli majorVersion");
        checkEquals(1, fromCli.minorVersion, "cli minorVersion");
        checkEquals(1024, fromCli.headerSize, "cli headerSize");
        checkEquals(51200, fromCli.jpegPayloadBytes, "cli jpegPayloadBytes");
        checkEquals(1024, fromCli.jpegWidth, "cli jpegWidth");
        checkEquals(680, fromCli.jpegHeight, "cli jpegHeight");
        checkEquals(3, fromCli.boxCount, "cli boxCount");
        checkEquals(11, fromCli.activePdafPoints, "cli activePdafPoints");
        check(Math.abs(fromCli.rollDeg - 1.50) < 1e-6, "cli rollDeg");

        check(Z8CamController.parseLiveViewMetaJson("{\"foo\":1}") == null, "unrelated lv json returns null");
        check(Z8CamController.parseLiveViewCliLine("unrelated line") == null, "unrelated lv line returns null");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testLiveViewMetaJsonAndCliLineParser");
    }

    private static void testRegionCommandBuildersAndJsonParser() {
        // z8 region-read --json
        Z8CamController.CommandSpec readPtpip = Z8CamController.buildRegionReadCommand(
                "/bin/nknopen", "ptpip", "192.168.1.1:15740", "zh-CN");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "ptpip", "--ptpip-addr", "192.168.1.1:15740",
                "--lang", "zh-CN", "z8", "region-read", "--json"),
                readPtpip.argv, "region-read ptpip argv");

        Z8CamController.CommandSpec readUsb = Z8CamController.buildRegionReadCommand(
                "", "usb", "", "en");
        checkEquals(Arrays.asList(
                "nknopen", "--transport", "usb", "--lang", "en", "z8", "region-read", "--json"),
                readUsb.argv, "region-read usb argv");

        // z8 region-set strictly JP <-> CN only (with global --yes before z8)
        Z8CamController.CommandSpec setJp = Z8CamController.buildRegionSetCommand(
                "/bin/nknopen", "sim", "", "jp", false, "en");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "sim", "--lang", "en", "--yes",
                "z8", "region-set", "--dest", "JP"),
                setJp.argv, "region-set JP preserve wireless argv");
        check(setJp.argv.indexOf("--yes") < setJp.argv.indexOf("z8"),
                "region-set global --yes precedes z8");

        Z8CamController.CommandSpec setCnMatch = Z8CamController.buildRegionSetCommand(
                "/bin/nknopen", "ptpip", "10.0.0.1:15740", "0x09", true, "");
        checkEquals(Arrays.asList(
                "/bin/nknopen", "--transport", "ptpip", "--ptpip-addr", "10.0.0.1:15740", "--yes",
                "z8", "region-set", "--dest", "CN", "--match-wireless"),
                setCnMatch.argv, "region-set CN + --match-wireless argv");

        checkEquals("0x03", Z8CamController.defaultWirelessForPublicRegion("JP"), "JP default wireless 0x03");
        checkEquals("0x19", Z8CamController.defaultWirelessForPublicRegion("CN"), "CN default wireless 0x19");

        // Non-JP/CN regions MUST be rejected in public builds
        for (String bad : new String[] { "", "  ", "EU", "US", "KR", "UK", "0x01", "0x04", "0x05" }) {
            final String candidate = bad;
            assertThrowsIllegalArg(
                    () -> Z8CamController.buildRegionSetCommand("nknopen", "sim", "", candidate, false, ""),
                    "non-JP/CN region rejected: " + candidate);
        }

        // JSON status parser (matching exact cmd/nknopen/z8.go z8RegionStatusJSON)
        String rawJson = "connecting...\n{\n"
                + "  \"destination_code\": \"0x09\",\n"
                + "  \"destination_short\": \"CN\",\n"
                + "  \"destination_name\": \"China PRC (CN)\",\n"
                + "  \"public_switchable\": true,\n"
                + "  \"wireless_code\": \"0x19\",\n"
                + "  \"wireless_valid\": true,\n"
                + "  \"wireless_profile\": \"XT/87 2.4G=1-13 5G=36-64,149-165 80MHz\",\n"
                + "  \"raw_hex\": \"0919\"\n"
                + "}\n";
        Z8CamController.RegionStatus st = Z8CamController.parseRegionStatusJson(rawJson);
        check(st != null, "parsed region status JSON");
        checkEquals("0x09", st.destinationCode, "destination_code");
        checkEquals("CN", st.destinationShort, "destination_short");
        checkEquals("China PRC (CN)", st.destinationName, "destination_name");
        check(st.publicSwitchable, "public_switchable true");
        checkEquals("0x19", st.wirelessCode, "wireless_code");
        check(st.wirelessValid, "wireless_valid true");
        checkEquals("0919", st.rawHex, "raw_hex");
        String readout = st.formatReadout();
        check(readout.contains("CN") && readout.contains("0x09") && readout.contains("0x19"),
                "region readout includes dest & wireless: " + readout);

        check(Z8CamController.parseRegionStatusJson(null) == null, "null region json returns null");
        check(Z8CamController.parseRegionStatusJson("{\"foo\":1}") == null, "unrelated region json returns null");

        // SimCameraState region round-trip (preserve wireless vs match wireless)
        Z8CamController.SimCameraState sim = new Z8CamController.SimCameraState();
        Z8CamController.RegionStatus simInit = Z8CamController.parseRegionStatusJson(sim.regionStatusJson());
        check(simInit != null && "JP".equals(simInit.destinationShort) && "0x03".equals(simInit.wirelessCode),
                "sim initial region JP/0x03");
        Z8CamController.RegionStatus simCnKeep = sim.applyRegion("CN", false);
        check(simCnKeep != null && "CN".equals(simCnKeep.destinationShort) && "0x03".equals(simCnKeep.wirelessCode),
                "sim CN without --match-wireless preserves 0x03");
        Z8CamController.RegionStatus simCnMatch = sim.applyRegion("CN", true);
        check(simCnMatch != null && "CN".equals(simCnMatch.destinationShort) && "0x19".equals(simCnMatch.wirelessCode),
                "sim CN with --match-wireless sets 0x19");
        Z8CamController.RegionStatus simJpMatch = sim.applyRegion("JP", true);
        check(simJpMatch != null && "JP".equals(simJpMatch.destinationShort) && "0x03".equals(simJpMatch.wirelessCode),
                "sim JP with --match-wireless sets 0x03");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testRegionCommandBuildersAndJsonParser");
    }

    private static void testBinaryDiscoverySimStateAndZeroEmoji() throws Exception {
        // Binary discovery precedence
        File tmpDir = Files.createTempDirectory("nknopen-cam-test-").toFile();
        try {
            File nonExec = new File(tmpDir, "nknopen");
            check(nonExec.createNewFile(), "create non-exec file");
            check(nonExec.setExecutable(false), "mark non-exec");
            check(Z8CamController.resolveCliBinary(null, null, Collections.singletonList(tmpDir)) == null,
                    "non-executable candidate skipped");

            File execBin = new File(tmpDir, "nknopen-android-arm64");
            check(execBin.createNewFile(), "create exec candidate");
            check(execBin.setExecutable(true), "mark executable");
            File found = Z8CamController.resolveCliBinary(null, null, Collections.singletonList(tmpDir));
            check(found != null && execBin.getAbsolutePath().equals(found.getAbsolutePath()),
                    "searchDirs locates executable nknopen-android-arm64");

            File explicitBin = new File(tmpDir, "custom-bin");
            check(explicitBin.createNewFile() && explicitBin.setExecutable(true), "create explicit bin");
            File foundExplicit = Z8CamController.resolveCliBinary(
                    explicitBin.getAbsolutePath(), execBin.getAbsolutePath(), Collections.singletonList(tmpDir));
            check(foundExplicit != null && explicitBin.getAbsolutePath().equals(foundExplicit.getAbsolutePath()),
                    "explicitPath overrides env and searchDirs");
        } finally {
            File[] children = tmpDir.listFiles();
            if (children != null) {
                for (File c : children) {
                    //noinspection ResultOfMethodCallIgnored
                    c.delete();
                }
            }
            //noinspection ResultOfMethodCallIgnored
            tmpDir.delete();
        }

        // Simulator round-trip
        Z8CamController.SimCameraState sim = new Z8CamController.SimCameraState();
        Z8CamController.CameraStatus init = Z8CamController.parseStatusJson(sim.statusJson(false));
        check(init != null && "M".equals(init.exposureMode) && "Normal".equals(init.stillVR),
                "sim initial status valid");

        Z8CamController.SetOptions patch = new Z8CamController.SetOptions();
        patch.vr = "sport";
        patch.afMode = "mf";
        patch.drive = "C120";
        patch.subject = "vehicle";
        patch.iso = "1600";
        checkEquals(5, sim.apply(patch), "sim apply count");

        Z8CamController.CameraStatus updated = Z8CamController.parseStatusJson(sim.statusJson(true));
        check(updated != null, "sim updated status parses");
        check(updated.hostModeEnabled, "sim hostMode true");
        checkEquals("Sport", updated.stillVR, "sim VR updated");
        checkEquals("SportSynchro", updated.synchroVR, "sim SynchroVR updated");
        checkEquals("MF", updated.focusMode, "sim AF mode updated");
        checkEquals("C120", updated.releaseMode, "sim drive updated");
        checkEquals("Vehicle", updated.subjectDetect, "sim subject updated");
        checkEquals(1600, updated.iso, "sim ISO updated");

        Z8CamController.LiveViewMeta simLv = sim.buildSimLiveViewMeta(32768, 720, 480, "/cache/lv.jpg");
        checkEquals(720, simLv.jpegWidth, "sim lv width");
        checkEquals(2, simLv.boxes.size(), "sim lv boxes");
        check(simLv.formatSummary().contains("MF"), "sim lv reflects MF");

        // Zero color emoji check across all static option catalogs
        check(Z8CamController.containsColorEmoji("\uD83D\uDCF7 camera"), "emoji detector catches camera emoji");
        check(!Z8CamController.containsColorEmoji("Live Camera [Z8] 1/2000 f/2.8"), "plain technical ASCII clean");
        List<List<Z8CamController.Option>> allCatalogs = Arrays.asList(
                Z8CamController.TRANSPORTS,
                Z8CamController.EXPOSURE_MODES,
                Z8CamController.SHUTTERS,
                Z8CamController.APERTURES,
                Z8CamController.ISOS,
                Z8CamController.VR_MODES,
                Z8CamController.AF_MODES,
                Z8CamController.AF_AREAS,
                Z8CamController.DRIVES,
                Z8CamController.BURST_DRIVES,
                Z8CamController.SUBJECTS,
                Z8CamController.MEDIA_OPTIONS,
                Z8CamController.PUBLIC_REGIONS);
        for (List<Z8CamController.Option> cat : allCatalogs) {
            for (Z8CamController.Option opt : cat) {
                check(!Z8CamController.containsColorEmoji(opt.cliValue), "no emoji in cliValue " + opt.cliValue);
                check(!Z8CamController.containsColorEmoji(opt.title), "no emoji in title " + opt.title);
            }
        }

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testBinaryDiscoverySimStateAndZeroEmoji");
    }

    private static void testUsbPrioLensPatchBinAndCardStageCommands() {
        Z8CamController.CommandSpec stCmd = Z8CamController.buildUsbPrioCommand(
                "libnknopen.so", "ptpip", "192.168.1.1:15740", "status", "en");
        check(stCmd.argv.contains("usb-prio") && stCmd.argv.contains("status") && stCmd.argv.contains("--json"),
                "usb-prio status argv");
        Z8CamController.CommandSpec trCmd = Z8CamController.buildUsbPrioCommand(
                "libnknopen.so", "usb", "", "transfer", "zh-CN");
        check(trCmd.argv.contains("transfer"), "usb-prio transfer argv");
        boolean rejected = false;
        try {
            Z8CamController.buildUsbPrioCommand("nknopen", "usb", "", "bogus", "en");
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check(rejected, "invalid usb-prio action rejected");

        // Parse direct status JSON and wrapped Z8USBPrioResult.after JSON.
        Z8CamController.SimCameraState sim = new Z8CamController.SimCameraState();
        Z8CamController.UsbPrioStatus parsedDirect = Z8CamController.parseUsbPrioStatusJson(sim.usbPrioStatusJson());
        check(parsedDirect != null && "transfer".equals(parsedDirect.mode) && !parsedDirect.sensorActive
                && parsedDirect.thermalValid && parsedDirect.batteryPct == 85, "direct usb-prio JSON parsed");
        String wrapped = "{\"target_mode\":\"shooting\",\"after\":" + sim.applyUsbPrio("shooting") + "}";
        Z8CamController.UsbPrioStatus parsedWrapped = Z8CamController.parseUsbPrioStatusJson(wrapped);
        check(parsedWrapped != null && "shooting".equals(parsedWrapped.mode) && parsedWrapped.sensorActive
                && parsedWrapped.cmosC > 43.0, "wrapped usb-prio result JSON parsed");

        // Read-only lens, patch-bin inspect, and Wave-4 card-stage builders.
        Z8CamController.CommandSpec lensCmd = Z8CamController.buildLensCommand(
                "libnknopen.so", "ptpip", "192.168.1.1:15740", "optical", "en");
        check(lensCmd.argv.contains("lens") && lensCmd.argv.contains("optical"), "lens optical argv");
        boolean rejectedMut = false;
        try {
            Z8CamController.buildLensCommand("libnknopen.so", "usb", "", "servo-lab", "en");
        } catch (IllegalArgumentException expected) {
            rejectedMut = true;
        }
        check(rejectedMut, "mutating lens subcmd refused by read-only builder");

        Z8CamController.CommandSpec inspCmd = Z8CamController.buildPatchBinInspectCommand(
                "libnknopen.so", "/sdcard/Z_8_0312.bin", "/sdcard/ml_stub.txt", "en");
        check(inspCmd.argv.contains("inspect-bin") && inspCmd.argv.contains("--manifest"), "inspect-bin argv");

        Z8CamController.CommandSpec stageCmd = Z8CamController.buildCardStageCommand(
                "libnknopen.so", "/mnt/card", "/sdcard/nknmod", "sd-first", true, "en");
        check(stageCmd.argv.contains("card-stage") && stageCmd.argv.contains("--dry-run"), "card-stage argv");

        passed++;
        System.out.println("[PASS] Z8CamControllerTest.testUsbPrioLensPatchBinAndCardStageCommands");
    }
}
