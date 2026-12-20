// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java Nikon Z8 Live Camera (nknopen z8 cam) command builder,
 * JSON status/LiveView metadata parser, CLI binary locator, and
 * deterministic offline simulator state.
 *
 * Zero android.* or third-party dependencies so it compiles and runs
 * under both host JDK 11 unit tests and Android API 26-35.
 */
public final class Z8CamController {

    public static final String DEFAULT_PTPIP_ADDR = "192.168.1.1:15740";
    public static final int MIN_BURST_DURATION_MS = 100;
    public static final int MAX_BURST_DURATION_MS = 30000;
    public static final int DEFAULT_BURST_DURATION_MS = 1000;
    public static final int DEFAULT_CMD_TIMEOUT_MS = 20000;

    public static final class Option {
        public final String cliValue;
        public final String title;

        public Option(String cliValue, String title) {
            this.cliValue = cliValue;
            this.title = title;
        }
    }

    public static final List<Option> TRANSPORTS = Collections.unmodifiableList(Arrays.asList(
            new Option("ptpip", "ptpip"),
            new Option("usb", "usb"),
            new Option("sim", "sim")
    ));

    public static final List<Option> EXPOSURE_MODES = Collections.unmodifiableList(Arrays.asList(
            new Option("M", "M"),
            new Option("P", "P"),
            new Option("A", "A"),
            new Option("S", "S")
    ));

    public static final List<Option> SHUTTERS = Collections.unmodifiableList(Arrays.asList(
            new Option("1/32000", "1/32000"),
            new Option("1/16000", "1/16000"),
            new Option("1/8000", "1/8000"),
            new Option("1/4000", "1/4000"),
            new Option("1/2000", "1/2000"),
            new Option("1/1000", "1/1000"),
            new Option("1/500", "1/500"),
            new Option("1/250", "1/250"),
            new Option("1/125", "1/125"),
            new Option("1/60", "1/60"),
            new Option("1/30", "1/30"),
            new Option("1/15", "1/15"),
            new Option("1/8", "1/8"),
            new Option("1/4", "1/4"),
            new Option("0.5", "0.5s"),
            new Option("1", "1s"),
            new Option("2", "2s"),
            new Option("4", "4s"),
            new Option("bulb", "Bulb"),
            new Option("time", "Time")
    ));

    public static final List<Option> APERTURES = Collections.unmodifiableList(Arrays.asList(
            new Option("1.2", "f/1.2"),
            new Option("1.4", "f/1.4"),
            new Option("1.8", "f/1.8"),
            new Option("2.0", "f/2.0"),
            new Option("2.8", "f/2.8"),
            new Option("4.0", "f/4.0"),
            new Option("5.6", "f/5.6"),
            new Option("8.0", "f/8.0"),
            new Option("11", "f/11"),
            new Option("16", "f/16"),
            new Option("22", "f/22")
    ));

    public static final List<Option> ISOS = Collections.unmodifiableList(Arrays.asList(
            new Option("64", "64"),
            new Option("100", "100"),
            new Option("200", "200"),
            new Option("400", "400"),
            new Option("800", "800"),
            new Option("1600", "1600"),
            new Option("3200", "3200"),
            new Option("6400", "6400"),
            new Option("12800", "12800"),
            new Option("25600", "25600")
    ));

    public static final List<Option> VR_MODES = Collections.unmodifiableList(Arrays.asList(
            new Option("off", "Off"),
            new Option("normal", "Normal"),
            new Option("sport", "Sport")
    ));

    public static final List<Option> AF_MODES = Collections.unmodifiableList(Arrays.asList(
            new Option("af-s", "AF-S"),
            new Option("af-c", "AF-C"),
            new Option("mf", "MF")
    ));

    public static final List<Option> AF_AREAS = Collections.unmodifiableList(Arrays.asList(
            new Option("pinpoint", "Pinpoint"),
            new Option("single", "Single"),
            new Option("dyn-s", "Dynamic-S"),
            new Option("dyn-m", "Dynamic-M"),
            new Option("dyn-l", "Dynamic-L"),
            new Option("wide-s", "Wide-S"),
            new Option("wide-l", "Wide-L"),
            new Option("wide-c1", "Wide-C1"),
            new Option("wide-c2", "Wide-C2"),
            new Option("3d", "3D-Tracking"),
            new Option("auto", "Auto-Area")
    ));

    public static final List<Option> DRIVES = Collections.unmodifiableList(Arrays.asList(
            new Option("S", "S"),
            new Option("CL", "CL"),
            new Option("CH", "CH"),
            new Option("C15", "C15"),
            new Option("C30", "C30"),
            new Option("C60", "C60"),
            new Option("C120", "C120")
    ));

    public static final List<Option> BURST_DRIVES = Collections.unmodifiableList(Arrays.asList(
            new Option("CL", "CL"),
            new Option("CH", "CH"),
            new Option("C15", "C15"),
            new Option("C30", "C30"),
            new Option("C60", "C60"),
            new Option("C120", "C120")
    ));

    public static final List<Option> SUBJECTS = Collections.unmodifiableList(Arrays.asList(
            new Option("off", "Off"),
            new Option("auto", "Auto"),
            new Option("people", "People"),
            new Option("animal", "Animal"),
            new Option("vehicle", "Vehicle"),
            new Option("birds", "Birds"),
            new Option("airplanes", "Airplanes")
    ));

    public static final List<Option> MEDIA_OPTIONS = Collections.unmodifiableList(Arrays.asList(
            new Option("card", "Card"),
            new Option("sdram", "SDRAM")
    ));

    // Public destination switcher strictly allows Japan (0x00) <-> China PRC (0x09).
    public static final String REGION_JP_DEFAULT_WIRELESS = "0x03";
    public static final String REGION_CN_DEFAULT_WIRELESS = "0x19";

    public static final List<Option> PUBLIC_REGIONS = Collections.unmodifiableList(Arrays.asList(
            new Option("JP", "JP (0x00)"),
            new Option("CN", "CN (0x09)")
    ));

    public static final List<Option> USB_PRIO_ACTIONS = Collections.unmodifiableList(Arrays.asList(
            new Option("status", "Status"),
            new Option("transfer", "Transfer"),
            new Option("shooting", "Shooting")
    ));

    public static final List<Option> LENS_RO_SUBCMDS = Collections.unmodifiableList(Arrays.asList(
            new Option("info", "Info"),
            new Option("telemetry", "Telemetry"),
            new Option("pdaf", "PDAF"),
            new Option("optical", "Optical"),
            new Option("adapter", "Adapter"),
            new Option("mount-log", "Mount Log"),
            new Option("servo-read", "Servo Read"),
            new Option("selftest", "Selftest")
    ));

    private static final String[] CLI_BINARY_NAMES = new String[] {
            "nknopen", "nknopen-android-arm64", "libnknopen.so"
    };

    private static final Pattern LV_LINE_VER = Pattern.compile("LiveViewEx\\s+v(\\d+)\\.(\\d+):");
    private static final Pattern LV_LINE_HDR = Pattern.compile("\\bhdr=(\\d+)B");
    private static final Pattern LV_LINE_JPG = Pattern.compile("\\bjpg=(\\d+)B\\s+\\((\\d+)x(\\d+)\\)");
    private static final Pattern LV_LINE_DISP = Pattern.compile("\\bdisp=(\\d+)x(\\d+)");
    private static final Pattern LV_LINE_AF = Pattern.compile("AF\\(en=(\\d+)\\s+drv=(\\d+)\\s+judge=(\\d+)\\s+boxes=(\\d+)\\s+pdaf=(\\d+)\\)");
    private static final Pattern LV_LINE_THERMAL = Pattern.compile("\\bthermal=(\\d+)");
    private static final Pattern LV_LINE_ROLL = Pattern.compile("\\broll=([+-]?\\d+(?:\\.\\d+)?)\\s+deg");

    private Z8CamController() {
    }

    // ---- Value Objects ----

    public static final class SetOptions {
        public boolean hostMode;
        public String mode = "";
        public String iso = "";
        public String shutter = "";
        public String aperture = "";
        public String vr = "";
        public String afMode = "";
        public String afArea = "";
        public String drive = "";
        public String subject = "";

        public boolean hasAnySetting() {
            return !isEmpty(mode) || !isEmpty(iso) || !isEmpty(shutter) || !isEmpty(aperture)
                    || !isEmpty(vr) || !isEmpty(afMode) || !isEmpty(afArea)
                    || !isEmpty(drive) || !isEmpty(subject);
        }
    }

    public static final class CommandSpec {
        public final String title;
        public final List<String> argv;

        public CommandSpec(String title, List<String> argv) {
            this.title = title != null ? title : "";
            this.argv = Collections.unmodifiableList(new ArrayList<>(argv));
        }

        public String formatCommandLine() {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < argv.size(); i++) {
                if (i > 0) {
                    sb.append(' ');
                }
                String a = argv.get(i);
                if (a.isEmpty() || a.indexOf(' ') >= 0 || a.indexOf('\t') >= 0 || a.indexOf('"') >= 0) {
                    sb.append('"').append(a.replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
                } else {
                    sb.append(a);
                }
            }
            return sb.toString();
        }
    }

    public static final class ExecResult {
        public final int exitCode;
        public final String output;
        public final boolean timedOut;

        public ExecResult(int exitCode, String output, boolean timedOut) {
            this.exitCode = exitCode;
            this.output = output != null ? output : "";
            this.timedOut = timedOut;
        }

        public boolean succeeded() {
            return !timedOut && exitCode == 0;
        }
    }

    public static final class CameraStatus {
        public String capturedAt = "";
        public boolean hostModeEnabled;
        public String exposureMode = "-";
        public String shutter = "-";
        public String aperture = "-";
        public int iso;
        public String expComp = "-";
        public String wb = "-";
        public String metering = "-";
        public String releaseMode = "-";
        public int clFps;
        public int chFps;
        public int burstNumber;
        public String compression = "-";
        public String rawCompression = "-";
        public String focusMode = "-";
        public String stillAfMode = "-";
        public String afArea = "-";
        public String subjectDetect = "-";
        public String stillVR = "-";
        public String movVR = "-";
        public String movEVR = "-";
        public String lensVR = "-";
        public String synchroVR = "-";
        public int focusPosition;
        public int readErrorCount;
        public final Map<String, String> readErrors = new LinkedHashMap<>();

        public String isoDisplay() {
            return iso > 0 ? String.valueOf(iso) : "-";
        }

        public String evShortDisplay() {
            String trimmed = expComp != null ? expComp.trim() : "";
            if (trimmed.isEmpty() || "-".equals(trimmed)) {
                return "-";
            }
            int paren = trimmed.indexOf(" (");
            return paren > 0 ? trimmed.substring(0, paren) : trimmed;
        }

        public String driveDisplay() {
            String m = releaseMode != null ? releaseMode.trim() : "";
            if (m.isEmpty() || "-".equals(m)) {
                return "-";
            }
            if ("CH".equals(m) && chFps > 0) {
                return "CH (" + chFps + "fps)";
            }
            if ("CL".equals(m) && clFps > 0) {
                return "CL (" + clFps + "fps)";
            }
            return m;
        }

        public String afSummaryDisplay() {
            String primary = (!isEmpty(focusMode) && !"-".equals(focusMode)) ? focusMode : stillAfMode;
            List<String> parts = new ArrayList<>();
            if (!isEmpty(primary) && !"-".equals(primary)) {
                parts.add(primary);
            }
            if (!isEmpty(afArea) && !"-".equals(afArea)) {
                parts.add(afArea);
            }
            if (!isEmpty(subjectDetect) && !"-".equals(subjectDetect)
                    && !"off".equalsIgnoreCase(subjectDetect.trim())) {
                parts.add(subjectDetect);
            }
            if (parts.isEmpty()) {
                return "-";
            }
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < parts.size(); i++) {
                if (i > 0) {
                    sb.append(" / ");
                }
                sb.append(parts.get(i));
            }
            return sb.toString();
        }
    }

    public static final class LiveViewBox {
        public final int index;
        public final int width;
        public final int height;
        public final int centerX;
        public final int centerY;

        public LiveViewBox(int index, int width, int height, int centerX, int centerY) {
            this.index = index;
            this.width = width;
            this.height = height;
            this.centerX = centerX;
            this.centerY = centerY;
        }
    }

    public static final class LiveViewMeta {
        public String capturedAt = "";
        public String outFile = "";
        public int majorVersion;
        public int minorVersion;
        public int headerSize;
        public int jpegSize;
        public int wholeDisplayWidth;
        public int wholeDisplayHeight;
        public int jpegWidth;
        public int jpegHeight;
        public int jpegPayloadBytes;
        public int afEnabled;
        public int focusDriving;
        public int focusJudgement;
        public int boxCount;
        public int subjectStartIdx;
        public int activePdafPoints;
        public int thermalWarning;
        public double rollDeg = Double.NaN;
        public final List<LiveViewBox> boxes = new ArrayList<>();

        public String formatSummary() {
            String ver = (majorVersion > 0 || minorVersion > 0)
                    ? ("v" + majorVersion + "." + minorVersion) : "0x9428";
            String dims = (jpegWidth > 0 && jpegHeight > 0)
                    ? (jpegWidth + "x" + jpegHeight) : "-";
            int bytes = jpegPayloadBytes > 0 ? jpegPayloadBytes : jpegSize;
            String sz = bytes >= 1024
                    ? String.format(Locale.US, "%.1f KiB", bytes / 1024.0)
                    : (bytes + " B");
            String afState;
            if (focusJudgement == 1) {
                afState = "AF LOCK";
            } else if (focusDriving != 0) {
                afState = "AF SEEK";
            } else if (afEnabled != 0) {
                afState = "AF ON";
            } else {
                afState = "MF";
            }
            StringBuilder sb = new StringBuilder();
            sb.append(ver).append(" | ").append(dims).append(" | ").append(sz)
                    .append(" | ").append(afState)
                    .append(" | boxes=").append(boxes.isEmpty() ? boxCount : boxes.size())
                    .append(" | PDAF=").append(activePdafPoints);
            if (!Double.isNaN(rollDeg)) {
                sb.append(String.format(Locale.US, " | roll=%.1f deg", rollDeg));
            }
            if (thermalWarning > 0) {
                sb.append(" | TEMP=").append(thermalWarning);
            }
            return sb.toString();
        }
    }

    public static final class RegionStatus {
        public String destinationCode = "-";
        public String destinationShort = "-";
        public String destinationName = "-";
        public boolean publicSwitchable;
        public String wirelessCode = "-";
        public boolean wirelessValid;
        public String wirelessProfile = "-";
        public String rawHex = "";

        public String formatReadout() {
            StringBuilder sb = new StringBuilder();
            sb.append(destinationShort);
            if (!isEmpty(destinationCode) && !"-".equals(destinationCode)) {
                sb.append(" (").append(destinationCode);
                if (!isEmpty(destinationName) && !"-".equals(destinationName)) {
                    sb.append(", ").append(destinationName);
                }
                sb.append(')');
            }
            sb.append('\n');
            sb.append("Radio: ").append(wirelessCode);
            if (!isEmpty(wirelessProfile) && !"-".equals(wirelessProfile)) {
                sb.append(" [").append(wirelessProfile).append(']');
            }
            return sb.toString();
        }
    }

    // ---- Command Builders ----

    public static String normalizeTransport(String transport) {
        String t = trimToEmpty(transport).toLowerCase(Locale.US);
        if (t.isEmpty()) {
            return "ptpip";
        }
        if ("ptpip".equals(t) || "usb".equals(t) || "sim".equals(t)) {
            return t;
        }
        throw new IllegalArgumentException("unsupported transport: " + transport);
    }

    public static String normalizeMedia(String media) {
        String m = trimToEmpty(media).toLowerCase(Locale.US);
        if (m.isEmpty()) {
            return "card";
        }
        if ("card".equals(m) || "sdram".equals(m)) {
            return m;
        }
        throw new IllegalArgumentException("invalid media (want card|sdram): " + media);
    }

    public static int parseBurstDurationMs(String raw) {
        String s = trimToEmpty(raw);
        if (s.isEmpty()) {
            return -1;
        }
        int val;
        try {
            val = Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
        if (val < MIN_BURST_DURATION_MS || val > MAX_BURST_DURATION_MS) {
            return -1;
        }
        return val;
    }

    public static String normalizePublicRegion(String dest) {
        String d = trimToEmpty(dest).toUpperCase(Locale.US);
        if ("JP".equals(d) || "0X00".equals(d)) {
            return "JP";
        }
        if ("CN".equals(d) || "0X09".equals(d)) {
            return "CN";
        }
        throw new IllegalArgumentException("public region must be JP or CN: " + dest);
    }

    public static String defaultWirelessForPublicRegion(String dest) {
        return "JP".equals(normalizePublicRegion(dest))
                ? REGION_JP_DEFAULT_WIRELESS
                : REGION_CN_DEFAULT_WIRELESS;
    }

    private static List<String> buildZ8Prefix(
            String binaryPath,
            String transport,
            String ptpipAddr,
            boolean assumeYes,
            String lang) {
        String bin = trimToEmpty(binaryPath);
        if (bin.isEmpty()) {
            bin = "nknopen";
        }
        String normTrans = normalizeTransport(transport);
        List<String> argv = new ArrayList<>();
        argv.add(bin);
        argv.add("--transport");
        argv.add(normTrans);
        if ("ptpip".equals(normTrans)) {
            String addr = trimToEmpty(ptpipAddr);
            if (!addr.isEmpty()) {
                argv.add("--ptpip-addr");
                argv.add(addr);
            }
        }
        String cleanLang = trimToEmpty(lang);
        if (!cleanLang.isEmpty()) {
            argv.add("--lang");
            argv.add(cleanLang);
        }
        if (assumeYes) {
            argv.add("--yes");
        }
        argv.add("z8");
        return argv;
    }

    private static List<String> buildGlobalPrefix(
            String binaryPath,
            String transport,
            String ptpipAddr,
            boolean assumeYes,
            String lang) {
        List<String> argv = buildZ8Prefix(binaryPath, transport, ptpipAddr, assumeYes, lang);
        argv.add("cam");
        return argv;
    }

    public static CommandSpec buildRegionReadCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String lang) {
        List<String> argv = buildZ8Prefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("region-read");
        argv.add("--json");
        return new CommandSpec("z8 region-read --json", argv);
    }

    public static CommandSpec buildUsbPrioCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String action,
            String lang) {
        String act = validateChoice(trimToEmpty(action), USB_PRIO_ACTIONS, "usb-prio action");
        List<String> argv = buildZ8Prefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("usb-prio");
        argv.add(act);
        argv.add("--json");
        return new CommandSpec("z8 usb-prio " + act + " --json", argv);
    }

    public static CommandSpec buildLensCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String subcmd,
            String lang) {
        String sub = validateChoice(trimToEmpty(subcmd), LENS_RO_SUBCMDS, "read-only lens subcommand");
        List<String> argv = buildZ8Prefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("lens");
        argv.add(sub);
        argv.add("--json");
        return new CommandSpec("z8 lens " + sub + " --json", argv);
    }

    public static CommandSpec buildPatchBinInspectCommand(
            String binaryPath,
            String inPath,
            String manifestPath,
            String lang) {
        String cleanIn = trimToEmpty(inPath);
        if (cleanIn.isEmpty()) {
            throw new IllegalArgumentException("patch-bin inspect requires input .bin path");
        }
        String bin = trimToEmpty(binaryPath);
        if (bin.isEmpty()) {
            bin = "nknopen";
        }
        List<String> argv = new ArrayList<>();
        argv.add(bin);
        String cleanLang = trimToEmpty(lang);
        if (!cleanLang.isEmpty()) {
            argv.add("--lang");
            argv.add(cleanLang);
        }
        argv.add("z8");
        argv.add("inspect-bin");
        argv.add("--in");
        argv.add(cleanIn);
        String cleanMan = trimToEmpty(manifestPath);
        if (!cleanMan.isEmpty()) {
            argv.add("--manifest");
            argv.add(cleanMan);
        }
        argv.add("--json");
        return new CommandSpec("z8 inspect-bin --json", argv);
    }

    public static CommandSpec buildCardStageCommand(
            String binaryPath,
            String cardDir,
            String distDir,
            String bootOrder,
            boolean dryRun,
            String lang) {
        String cleanCard = trimToEmpty(cardDir);
        if (cleanCard.isEmpty()) {
            throw new IllegalArgumentException("card-stage requires target card directory");
        }
        String bin = trimToEmpty(binaryPath);
        if (bin.isEmpty()) {
            bin = "nknopen";
        }
        List<String> argv = new ArrayList<>();
        argv.add(bin);
        String cleanLang = trimToEmpty(lang);
        if (!cleanLang.isEmpty()) {
            argv.add("--lang");
            argv.add(cleanLang);
        }
        argv.add("z8");
        argv.add("card-stage");
        argv.add("--card");
        argv.add(cleanCard);
        String cleanDist = trimToEmpty(distDir);
        if (!cleanDist.isEmpty()) {
            argv.add("--dist");
            argv.add(cleanDist);
        }
        String cleanBoot = trimToEmpty(bootOrder);
        if (!cleanBoot.isEmpty()) {
            argv.add("--boot-order");
            argv.add(cleanBoot);
        }
        if (dryRun) {
            argv.add("--dry-run");
        }
        argv.add("--json");
        return new CommandSpec("z8 card-stage --json", argv);
    }

    public static CommandSpec buildRegionSetCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String dest,
            boolean matchWireless,
            String lang) {
        String canonicalDest = normalizePublicRegion(dest);
        List<String> argv = buildZ8Prefix(binaryPath, transport, ptpipAddr, true, lang);
        argv.add("region-set");
        argv.add("--dest");
        argv.add(canonicalDest);
        if (matchWireless) {
            argv.add("--match-wireless");
        }
        String title = "z8 region-set --dest " + canonicalDest + (matchWireless ? " --match-wireless" : "");
        return new CommandSpec(title, argv);
    }

    public static CommandSpec buildStatusCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            boolean hostMode,
            String lang) {
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("status");
        if (hostMode) {
            argv.add("--host-mode");
        }
        argv.add("--json");
        return new CommandSpec("z8 cam status --json", argv);
    }

    public static CommandSpec buildAfDriveCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            boolean hostMode,
            String lang) {
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("af");
        if (hostMode) {
            argv.add("--host-mode");
        }
        argv.add("--drive");
        return new CommandSpec("z8 cam af --drive", argv);
    }

    public static CommandSpec buildShootCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String media,
            boolean withAf,
            boolean hostMode,
            String outPath,
            String lang) {
        String normMedia = normalizeMedia(media);
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, true, lang);
        argv.add("shoot");
        if (hostMode) {
            argv.add("--host-mode");
        }
        argv.add("--media");
        argv.add(normMedia);
        if (withAf) {
            argv.add("--af");
        }
        String cleanOut = trimToEmpty(outPath);
        if ("sdram".equals(normMedia) && !cleanOut.isEmpty()) {
            argv.add("--out");
            argv.add(cleanOut);
        }
        String title = "z8 cam shoot (" + normMedia + (withAf ? " + AF" : "") + ")";
        return new CommandSpec(title, argv);
    }

    public static CommandSpec buildBurstCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String drive,
            int durationMs,
            String media,
            boolean useGrip,
            boolean hostMode,
            String outDir,
            String lang) {
        if (durationMs < MIN_BURST_DURATION_MS || durationMs > MAX_BURST_DURATION_MS) {
            throw new IllegalArgumentException(
                    "burst duration must be " + MIN_BURST_DURATION_MS + ".." + MAX_BURST_DURATION_MS + " ms");
        }
        String normMedia = normalizeMedia(media);
        String cleanDrive = trimToEmpty(drive);
        if (!cleanDrive.isEmpty()) {
            cleanDrive = validateChoice(cleanDrive, BURST_DRIVES, "burst drive");
        }

        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, true, lang);
        argv.add("burst");
        if (hostMode) {
            argv.add("--host-mode");
        }
        if (!cleanDrive.isEmpty()) {
            argv.add("--drive");
            argv.add(cleanDrive);
        }
        argv.add("--duration-ms");
        argv.add(String.valueOf(durationMs));
        argv.add("--media");
        argv.add(normMedia);
        if (useGrip) {
            argv.add("--grip");
        }
        String cleanDir = trimToEmpty(outDir);
        if ("sdram".equals(normMedia) && !cleanDir.isEmpty()) {
            argv.add("--out-dir");
            argv.add(cleanDir);
        }
        String title = "z8 cam burst (" + (cleanDrive.isEmpty() ? "current" : cleanDrive)
                + ", " + durationMs + "ms" + (useGrip ? ", grip" : "") + ")";
        return new CommandSpec(title, argv);
    }

    public static CommandSpec buildSetCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            SetOptions opts,
            String lang) {
        if (opts == null || !opts.hasAnySetting()) {
            throw new IllegalArgumentException("at least one setting must be selected");
        }
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("set");
        if (opts.hostMode) {
            argv.add("--host-mode");
        }
        appendValidatedFlag(argv, "--mode", opts.mode, EXPOSURE_MODES, "mode");
        appendValidatedIso(argv, opts.iso);
        appendValidatedFlag(argv, "--shutter", opts.shutter, SHUTTERS, "shutter");
        appendValidatedFlag(argv, "--aperture", opts.aperture, APERTURES, "aperture");
        appendValidatedFlag(argv, "--vr", opts.vr, VR_MODES, "vr");
        appendValidatedFlag(argv, "--af-mode", opts.afMode, AF_MODES, "af-mode");
        appendValidatedFlag(argv, "--af-area", opts.afArea, AF_AREAS, "af-area");
        appendValidatedFlag(argv, "--drive", opts.drive, DRIVES, "drive");
        appendValidatedFlag(argv, "--subject", opts.subject, SUBJECTS, "subject");
        return new CommandSpec("z8 cam set", argv);
    }

    public static CommandSpec buildLiveViewStartCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String lang) {
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("liveview");
        argv.add("--start");
        return new CommandSpec("z8 cam liveview --start", argv);
    }

    public static CommandSpec buildLiveViewStopCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String lang) {
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("liveview");
        argv.add("--stop");
        return new CommandSpec("z8 cam liveview --stop", argv);
    }

    public static CommandSpec buildLiveViewGrabCommand(
            String binaryPath,
            String transport,
            String ptpipAddr,
            String framePath,
            String metaJsonPath,
            boolean noAutoStart,
            String lang) {
        String cleanFrame = trimToEmpty(framePath);
        if (cleanFrame.isEmpty()) {
            throw new IllegalArgumentException("frame output path is required");
        }
        List<String> argv = buildGlobalPrefix(binaryPath, transport, ptpipAddr, false, lang);
        argv.add("liveview");
        argv.add("--frame");
        argv.add(cleanFrame);
        String cleanMeta = trimToEmpty(metaJsonPath);
        if (!cleanMeta.isEmpty()) {
            argv.add("--meta-json");
            argv.add(cleanMeta);
        }
        if (noAutoStart) {
            argv.add("--no-auto-start");
        }
        return new CommandSpec("z8 cam liveview --frame", argv);
    }

    private static void appendValidatedFlag(
            List<String> argv, String flag, String value, List<Option> allowed, String label) {
        String clean = trimToEmpty(value);
        if (clean.isEmpty()) {
            return;
        }
        String canonical = validateChoice(clean, allowed, label);
        argv.add(flag);
        argv.add(canonical);
    }

    private static void appendValidatedIso(List<String> argv, String isoRaw) {
        String clean = trimToEmpty(isoRaw);
        if (clean.isEmpty()) {
            return;
        }
        int iso;
        try {
            iso = Integer.parseInt(clean);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("invalid ISO: " + isoRaw);
        }
        if (iso < 32 || iso > 51200) {
            throw new IllegalArgumentException("ISO out of Z8 range 32..51200: " + iso);
        }
        argv.add("--iso");
        argv.add(String.valueOf(iso));
    }

    private static String validateChoice(String value, List<Option> allowed, String label) {
        for (Option opt : allowed) {
            if (opt.cliValue.equalsIgnoreCase(value)) {
                return opt.cliValue;
            }
        }
        throw new IllegalArgumentException("invalid " + label + ": " + value);
    }

    // ---- CLI Binary Discovery & Execution ----

    public static File resolveCliBinary(String explicitPath, String envBin, List<File> searchDirs) {
        File hit = checkExecutable(explicitPath);
        if (hit != null) {
            return hit;
        }
        hit = checkExecutable(envBin);
        if (hit != null) {
            return hit;
        }
        if (searchDirs != null) {
            for (File dir : searchDirs) {
                if (dir == null || !dir.isDirectory()) {
                    continue;
                }
                for (String name : CLI_BINARY_NAMES) {
                    File candidate = new File(dir, name);
                    if (candidate.isFile() && candidate.canExecute()) {
                        return candidate;
                    }
                }
            }
        }
        return null;
    }

    private static File checkExecutable(String path) {
        String clean = trimToEmpty(path);
        if (clean.isEmpty()) {
            return null;
        }
        File f = new File(clean);
        return (f.isFile() && f.canExecute()) ? f : null;
    }

    public static ExecResult execute(CommandSpec spec, int timeoutMs) throws IOException {
        if (spec == null || spec.argv.isEmpty()) {
            throw new IllegalArgumentException("empty command spec");
        }
        ProcessBuilder pb = new ProcessBuilder(spec.argv);
        pb.redirectErrorStream(true);
        final Process proc = pb.start();

        final ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                try (InputStream in = proc.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = in.read(buf)) >= 0) {
                        outBuf.write(buf, 0, n);
                    }
                } catch (IOException ignored) {
                }
            }
        }, "nknopen-cli-read");
        reader.setDaemon(true);
        reader.start();

        boolean finished;
        try {
            finished = proc.waitFor(Math.max(1000, timeoutMs), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            proc.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IOException("Command interrupted: " + spec.title, e);
        }
        if (!finished) {
            proc.destroyForcibly();
        }
        try {
            reader.join(1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        String text = new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
        int code = finished ? proc.exitValue() : -1;
        return new ExecResult(code, text, !finished);
    }

    // ---- JSON Status & LiveView Metadata Parsers ----

    public static CameraStatus parseStatusJson(String text) {
        String slice = extractOutermostJsonObject(text);
        if (slice == null) {
            return null;
        }
        Object parsed = parseJsonValue(slice);
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        Map<?, ?> dict = (Map<?, ?>) parsed;
        // Require at least one known camera status key so arbitrary JSON is rejected.
        if (!dict.containsKey("exposure_mode")
                && !dict.containsKey("shutter")
                && !dict.containsKey("iso")
                && !dict.containsKey("still_vr")
                && !dict.containsKey("captured_at")) {
            return null;
        }

        CameraStatus st = new CameraStatus();
        st.capturedAt = getStr(dict, "captured_at", "");
        st.hostModeEnabled = getBool(dict, "host_mode_enabled", false);
        st.exposureMode = getStr(dict, "exposure_mode", "-");
        st.shutter = getStr(dict, "shutter", "-");
        st.aperture = getStr(dict, "aperture", "-");
        st.iso = getInt(dict, "iso", 0);
        st.expComp = getStr(dict, "exp_comp", "-");
        st.wb = getStr(dict, "wb", "-");
        st.metering = getStr(dict, "metering", "-");
        st.releaseMode = getStr(dict, "release_mode", "-");
        st.clFps = getInt(dict, "cl_fps", 0);
        st.chFps = getInt(dict, "ch_fps", 0);
        st.burstNumber = getInt(dict, "burst_number", 0);
        st.compression = getStr(dict, "compression", "-");
        st.rawCompression = getStr(dict, "raw_compression", "-");
        st.focusMode = getStr(dict, "focus_mode", "-");
        st.stillAfMode = getStr(dict, "still_af_mode", "-");
        st.afArea = getStr(dict, "af_area", "-");
        st.subjectDetect = getStr(dict, "subject_detect", "-");
        st.stillVR = getStr(dict, "still_vr", "-");
        st.movVR = getStr(dict, "mov_vr", "-");
        st.movEVR = getStr(dict, "mov_evr", "-");
        st.lensVR = getStr(dict, "lens_vr", "-");
        st.synchroVR = getStr(dict, "synchro_vr", "-");
        st.focusPosition = getInt(dict, "focus_position", 0);

        Object errsObj = dict.get("read_errors");
        if (errsObj instanceof Map<?, ?>) {
            Map<?, ?> errMap = (Map<?, ?>) errsObj;
            for (Map.Entry<?, ?> e : errMap.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    st.readErrors.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
            st.readErrorCount = st.readErrors.size();
        }
        return st;
    }

    public static RegionStatus parseRegionStatusJson(String text) {
        String slice = extractOutermostJsonObject(text);
        if (slice == null) {
            return null;
        }
        Object parsed = parseJsonValue(slice);
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        Map<?, ?> dict = (Map<?, ?>) parsed;
        if (!dict.containsKey("destination_code") && !dict.containsKey("destination_short")) {
            return null;
        }
        RegionStatus st = new RegionStatus();
        st.destinationCode = getStr(dict, "destination_code", "-");
        st.destinationShort = getStr(dict, "destination_short", "-");
        st.destinationName = getStr(dict, "destination_name", "-");
        st.publicSwitchable = getBool(dict, "public_switchable", false);
        st.wirelessCode = getStr(dict, "wireless_code", "-");
        st.wirelessValid = getBool(dict, "wireless_valid", false);
        st.wirelessProfile = getStr(dict, "wireless_profile", "-");
        st.rawHex = getStr(dict, "raw_hex", "");
        return st;
    }

    public static final class UsbPrioStatus {
        public String capturedAt = "";
        public String mode = "unknown";
        public boolean sensorActive = true;
        public boolean nativePtp;
        public int sysMode;
        public int appSubState;
        public boolean thermalValid;
        public String thermalSource = "none";
        public double cmosC;
        public double mainC;
        public double cfxC;
        public double wifiC;
        public double maxC;
        public int maxWarnLevel;
        public boolean hotCardIcon;
        public boolean batteryValid;
        public int batteryPct;
        public boolean pdActive;

        public String formatReadout() {
            String modeTag = mode != null ? mode.toUpperCase(Locale.US) : "UNKNOWN";
            if (!thermalValid) {
                return String.format(Locale.US, "Mode=%s (sensor=%s) | Temp unavailable",
                        modeTag, sensorActive ? "ON" : "OFF");
            }
            String warn = hotCardIcon ? "HOT CARD"
                    : (maxWarnLevel >= 1 ? ("WARN L" + maxWarnLevel)
                    : (maxC >= 52.0 ? "WARM" : "NORMAL"));
            String batt = batteryValid ? String.format(Locale.US, " | Bat=%d%%%s", batteryPct, pdActive ? " PD" : "") : "";
            return String.format(Locale.US,
                    "Mode=%s (%s) | CMOS=%.1fC Main=%.1fC CFX=%.1fC Max=%.1fC [%s]%s",
                    modeTag, sensorActive ? "ON" : "OFF", cmosC, mainC, cfxC, maxC, warn, batt);
        }
    }

    public static UsbPrioStatus parseUsbPrioStatusJson(String text) {
        String slice = extractOutermostJsonObject(text);
        if (slice == null) {
            return null;
        }
        Object parsed = parseJsonValue(slice);
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        Map<?, ?> root = (Map<?, ?>) parsed;
        Map<?, ?> dict = root;
        // Handle wrapped Z8USBPrioResult from `z8 usb-prio transfer|shooting --json`.
        if (!dict.containsKey("thermal") && dict.get("after") instanceof Map<?, ?>) {
            dict = (Map<?, ?>) dict.get("after");
        }
        if (!dict.containsKey("mode") && !dict.containsKey("thermal")) {
            return null;
        }
        UsbPrioStatus st = new UsbPrioStatus();
        st.capturedAt = getStr(dict, "captured_at", "");
        st.mode = getStr(dict, "mode", "unknown");
        st.sensorActive = getBool(dict, "sensor_active", true);
        st.nativePtp = getBool(dict, "native_ptp", false);
        st.sysMode = getInt(dict, "sys_mode", 0);
        st.appSubState = getInt(dict, "app_substate", 0);
        Object thermObj = dict.get("thermal");
        if (thermObj instanceof Map<?, ?>) {
            Map<?, ?> t = (Map<?, ?>) thermObj;
            st.thermalValid = getBool(t, "valid", false);
            st.thermalSource = getStr(t, "source", "none");
            st.cmosC = getDouble(t, "cmos_c", 0.0);
            st.mainC = getDouble(t, "main_c", 0.0);
            st.cfxC = getDouble(t, "cfx_c", 0.0);
            st.wifiC = getDouble(t, "wifi_c", 0.0);
            st.maxC = getDouble(t, "max_c", 0.0);
            int w = getInt(t, "body_still_warn", 0);
            w = Math.max(w, getInt(t, "body_video_warn", 0));
            w = Math.max(w, getInt(t, "cfx_std_warn", 0));
            w = Math.max(w, getInt(t, "cfx_vid_warn", 0));
            st.maxWarnLevel = w;
            st.hotCardIcon = getBool(t, "hot_card_icon", false);
            st.batteryValid = getBool(t, "battery_valid", false);
            st.batteryPct = getInt(t, "battery_pct", 0);
            st.pdActive = getBool(t, "pd_active", false);
        }
        return st;
    }

    public static LiveViewMeta parseLiveViewMetaJson(String text) {
        String slice = extractOutermostJsonObject(text);
        if (slice == null) {
            return null;
        }
        Object parsed = parseJsonValue(slice);
        if (!(parsed instanceof Map<?, ?>)) {
            return null;
        }
        Map<?, ?> root = (Map<?, ?>) parsed;
        Map<?, ?> hdr = root;
        Object hdrObj = root.get("header");
        if (hdrObj instanceof Map<?, ?>) {
            hdr = (Map<?, ?>) hdrObj;
        }
        if (!hdr.containsKey("major_version")
                && !hdr.containsKey("jpeg_width")
                && !hdr.containsKey("whole_display_width")
                && !hdr.containsKey("jpeg_payload_bytes")) {
            return null;
        }

        LiveViewMeta meta = new LiveViewMeta();
        meta.capturedAt = getStr(root, "captured_at", "");
        meta.outFile = getStr(root, "out_file", "");
        meta.majorVersion = getInt(hdr, "major_version", 0);
        meta.minorVersion = getInt(hdr, "minor_version", 0);
        meta.headerSize = getInt(hdr, "header_size", 0);
        meta.jpegSize = getInt(hdr, "jpeg_size", 0);
        meta.wholeDisplayWidth = getInt(hdr, "whole_display_width", 0);
        meta.wholeDisplayHeight = getInt(hdr, "whole_display_height", 0);
        meta.jpegWidth = getInt(hdr, "jpeg_width", 0);
        meta.jpegHeight = getInt(hdr, "jpeg_height", 0);
        meta.jpegPayloadBytes = getInt(hdr, "jpeg_payload_bytes", 0);
        meta.afEnabled = getInt(hdr, "af_enabled", 0);
        meta.focusDriving = getInt(hdr, "focus_driving", 0);
        meta.focusJudgement = getInt(hdr, "focus_judgement", 0);
        meta.boxCount = getInt(hdr, "box_count", 0);
        meta.subjectStartIdx = getInt(hdr, "subject_start_idx", 0);
        meta.activePdafPoints = getInt(hdr, "active_pdaf_points", 0);
        meta.thermalWarning = getInt(hdr, "thermal_warning", 0);
        meta.rollDeg = getDouble(hdr, "roll_deg", Double.NaN);

        Object boxesObj = hdr.get("boxes");
        if (boxesObj instanceof List<?>) {
            List<?> rawBoxes = (List<?>) boxesObj;
            for (int i = 0; i < rawBoxes.size(); i++) {
                Object item = rawBoxes.get(i);
                if (item instanceof Map<?, ?>) {
                    Map<?, ?> bm = (Map<?, ?>) item;
                    int idx = getInt(bm, "index", i);
                    int w = getInt(bm, "width", 0);
                    int h = getInt(bm, "height", 0);
                    int cx = getInt(bm, "center_x", 0);
                    int cy = getInt(bm, "center_y", 0);
                    meta.boxes.add(new LiveViewBox(idx, w, h, cx, cy));
                }
            }
        }
        return meta;
    }

    public static LiveViewMeta parseLiveViewCliLine(String stdout) {
        if (isEmpty(stdout)) {
            return null;
        }
        Matcher mVer = LV_LINE_VER.matcher(stdout);
        Matcher mJpg = LV_LINE_JPG.matcher(stdout);
        if (!mVer.find() && !mJpg.find()) {
            return null;
        }
        LiveViewMeta meta = new LiveViewMeta();
        mVer.reset();
        if (mVer.find()) {
            meta.majorVersion = parseIntSafe(mVer.group(1), 0);
            meta.minorVersion = parseIntSafe(mVer.group(2), 0);
        }
        Matcher mHdr = LV_LINE_HDR.matcher(stdout);
        if (mHdr.find()) {
            meta.headerSize = parseIntSafe(mHdr.group(1), 0);
        }
        mJpg.reset();
        if (mJpg.find()) {
            meta.jpegPayloadBytes = parseIntSafe(mJpg.group(1), 0);
            meta.jpegSize = meta.jpegPayloadBytes;
            meta.jpegWidth = parseIntSafe(mJpg.group(2), 0);
            meta.jpegHeight = parseIntSafe(mJpg.group(3), 0);
        }
        Matcher mDisp = LV_LINE_DISP.matcher(stdout);
        if (mDisp.find()) {
            meta.wholeDisplayWidth = parseIntSafe(mDisp.group(1), 0);
            meta.wholeDisplayHeight = parseIntSafe(mDisp.group(2), 0);
        }
        Matcher mAf = LV_LINE_AF.matcher(stdout);
        if (mAf.find()) {
            meta.afEnabled = parseIntSafe(mAf.group(1), 0);
            meta.focusDriving = parseIntSafe(mAf.group(2), 0);
            meta.focusJudgement = parseIntSafe(mAf.group(3), 0);
            meta.boxCount = parseIntSafe(mAf.group(4), 0);
            meta.activePdafPoints = parseIntSafe(mAf.group(5), 0);
        }
        Matcher mTherm = LV_LINE_THERMAL.matcher(stdout);
        if (mTherm.find()) {
            meta.thermalWarning = parseIntSafe(mTherm.group(1), 0);
        }
        Matcher mRoll = LV_LINE_ROLL.matcher(stdout);
        if (mRoll.find()) {
            try {
                meta.rollDeg = Double.parseDouble(mRoll.group(1));
            } catch (NumberFormatException ignored) {
            }
        }
        return meta;
    }

    // ---- Deterministic Offline Simulator State (for --transport sim without external CLI) ----

    public static final class SimCameraState {
        private String mode = "M";
        private String shutter = "1/1000";
        private String aperture = "f/2.8";
        private int iso = 400;
        private String expComp = "+0.00 EV (0)";
        private String drive = "CH";
        private int clFps = 5;
        private int chFps = 20;
        private String afMode = "AF-C";
        private String afArea = "3D-Tracking";
        private String subject = "Birds";
        private String stillVR = "Normal";
        private String lensVR = "On";
        private String synchroVR = "NormalSynchro";
        private boolean liveViewActive = false;
        private int frameCounter = 0;
        private String regionDest = "JP";
        private String regionWireless = REGION_JP_DEFAULT_WIRELESS;
        private String usbPrioMode = "transfer";
        private double simCmosC = 39.5;
        private double simMainC = 41.0;
        private double simCfxC = 38.0;
        private double simWifiC = 37.0;

        public synchronized String usbPrioStatusJson() {
            boolean sensorOn = "shooting".equals(usbPrioMode);
            int sysMode = sensorOn ? 2 : 1;
            int appSub = sensorOn ? 9 : 5;
            double maxC = Math.max(Math.max(simCmosC, simMainC), Math.max(simCfxC, simWifiC));
            return String.format(Locale.US,
                    "{\"captured_at\":\"2026-01-01T00:00:00Z\",\"mode\":\"%s\",\"sensor_active\":%s,"
                            + "\"native_ptp\":true,\"sys_mode\":%d,\"app_substate\":%d,"
                            + "\"thermal\":{\"valid\":true,\"source\":\"nknprobe-ram\","
                            + "\"cmos_c\":%.2f,\"main_c\":%.2f,\"cfx_c\":%.2f,\"wifi_c\":%.2f,\"max_c\":%.2f,"
                            + "\"body_still_warn\":0,\"body_video_warn\":0,\"cfx_std_warn\":0,\"cfx_vid_warn\":0,"
                            + "\"hot_card_icon\":false,\"battery_valid\":true,\"battery_pct\":85,\"pd_active\":true}}",
                    usbPrioMode, sensorOn ? "true" : "false", sysMode, appSub,
                    simCmosC, simMainC, simCfxC, simWifiC, maxC);
        }

        public synchronized String applyUsbPrio(String action) {
            if ("transfer".equals(action)) {
                usbPrioMode = "transfer";
                simCmosC = 38.5;
                simMainC = 40.0;
            } else if ("shooting".equals(action)) {
                usbPrioMode = "shooting";
                simCmosC = 44.0;
                simMainC = 45.5;
            }
            return usbPrioStatusJson();
        }

        public synchronized String regionStatusJson() {
            boolean isJp = "JP".equals(regionDest);
            String destCode = isJp ? "0x00" : "0x09";
            String destName = isJp ? "Japan (JP)" : "China PRC (CN)";
            String profile = REGION_CN_DEFAULT_WIRELESS.equalsIgnoreCase(regionWireless)
                    ? "XT/87 2.4G=1-13 5G=36-64,149-165 80MHz"
                    : "XT/80 2.4G=1-13 5G=36-140 80MHz";
            String rawHex = (isJp ? "00" : "09")
                    + regionWireless.substring(regionWireless.length() - 2).toLowerCase(Locale.US);
            return String.format(Locale.US,
                    "{\"destination_code\":\"%s\",\"destination_short\":\"%s\","
                            + "\"destination_name\":\"%s\",\"public_switchable\":true,"
                            + "\"wireless_code\":\"%s\",\"wireless_valid\":true,"
                            + "\"wireless_profile\":\"%s\",\"raw_hex\":\"%s\"}",
                    destCode, regionDest, destName, regionWireless, profile, rawHex);
        }

        public synchronized RegionStatus applyRegion(String dest, boolean matchWireless) {
            regionDest = normalizePublicRegion(dest);
            if (matchWireless) {
                regionWireless = defaultWirelessForPublicRegion(regionDest);
            }
            return parseRegionStatusJson(regionStatusJson());
        }

        public synchronized String statusJson(boolean hostMode) {
            return String.format(Locale.US,
                    "{\"captured_at\":\"2026-01-01T00:00:00Z\",\"host_mode_enabled\":%s,"
                            + "\"exposure_mode\":\"%s\",\"iso\":%d,\"shutter\":\"%s\","
                            + "\"aperture\":\"%s\",\"exp_comp\":\"%s\",\"wb\":\"Auto\","
                            + "\"metering\":\"Matrix\",\"release_mode\":\"%s\","
                            + "\"cl_fps\":%d,\"ch_fps\":%d,\"burst_number\":1,"
                            + "\"compression\":\"RAW+JPEG\",\"raw_compression\":\"HE*\","
                            + "\"focus_mode\":\"%s\",\"still_af_mode\":\"%s\","
                            + "\"af_area\":\"%s\",\"subject_detect\":\"%s\","
                            + "\"still_vr\":\"%s\",\"mov_vr\":\"SameAsPhoto\",\"mov_evr\":\"Off\","
                            + "\"lens_vr\":\"%s\",\"synchro_vr\":\"%s\",\"focus_position\":1024}",
                    hostMode ? "true" : "false",
                    mode, iso, shutter, aperture, expComp, drive, clFps, chFps,
                    afMode, afMode, afArea, subject, stillVR, lensVR, synchroVR);
        }

        public synchronized int apply(SetOptions opts) {
            if (opts == null || !opts.hasAnySetting()) {
                throw new IllegalArgumentException("no settings to apply");
            }
            int count = 0;
            if (!isEmpty(opts.mode)) {
                mode = validateChoice(opts.mode.trim(), EXPOSURE_MODES, "mode");
                count++;
            }
            if (!isEmpty(opts.iso)) {
                int parsed = Integer.parseInt(opts.iso.trim());
                if (parsed < 32 || parsed > 51200) {
                    throw new IllegalArgumentException("ISO out of range");
                }
                iso = parsed;
                count++;
            }
            if (!isEmpty(opts.shutter)) {
                String canonical = validateChoice(opts.shutter.trim(), SHUTTERS, "shutter");
                shutter = titleFor(SHUTTERS, canonical);
                count++;
            }
            if (!isEmpty(opts.aperture)) {
                String canonical = validateChoice(opts.aperture.trim(), APERTURES, "aperture");
                aperture = titleFor(APERTURES, canonical);
                count++;
            }
            if (!isEmpty(opts.vr)) {
                String canonical = validateChoice(opts.vr.trim(), VR_MODES, "vr");
                stillVR = titleFor(VR_MODES, canonical);
                synchroVR = "off".equals(canonical) ? "Off/NA"
                        : ("sport".equals(canonical) ? "SportSynchro" : "NormalSynchro");
                count++;
            }
            if (!isEmpty(opts.afMode)) {
                String canonical = validateChoice(opts.afMode.trim(), AF_MODES, "af-mode");
                afMode = titleFor(AF_MODES, canonical);
                count++;
            }
            if (!isEmpty(opts.afArea)) {
                String canonical = validateChoice(opts.afArea.trim(), AF_AREAS, "af-area");
                afArea = titleFor(AF_AREAS, canonical);
                count++;
            }
            if (!isEmpty(opts.drive)) {
                drive = validateChoice(opts.drive.trim(), DRIVES, "drive");
                count++;
            }
            if (!isEmpty(opts.subject)) {
                String canonical = validateChoice(opts.subject.trim(), SUBJECTS, "subject");
                subject = titleFor(SUBJECTS, canonical);
                count++;
            }
            return count;
        }

        public synchronized void setLiveViewActive(boolean active) {
            this.liveViewActive = active;
        }

        public synchronized boolean isLiveViewActive() {
            return liveViewActive;
        }

        public synchronized int nextFrameNumber() {
            return ++frameCounter;
        }

        public synchronized LiveViewMeta buildSimLiveViewMeta(int jpegBytes, int width, int height, String outFile) {
            LiveViewMeta m = new LiveViewMeta();
            m.capturedAt = "2026-01-01T00:00:00Z";
            m.outFile = outFile != null ? outFile : "";
            m.majorVersion = 2;
            m.minorVersion = 1;
            m.headerSize = 1024;
            m.jpegSize = jpegBytes;
            m.jpegPayloadBytes = jpegBytes;
            m.wholeDisplayWidth = width;
            m.wholeDisplayHeight = height;
            m.jpegWidth = width;
            m.jpegHeight = height;
            m.afEnabled = "MF".equals(afMode) ? 0 : 1;
            m.focusDriving = 0;
            m.focusJudgement = "MF".equals(afMode) ? 0 : 1;
            m.boxCount = 2;
            m.subjectStartIdx = 1;
            m.activePdafPoints = "MF".equals(afMode) ? 0 : 9;
            m.thermalWarning = 0;
            m.rollDeg = 0.0;
            m.boxes.add(new LiveViewBox(0, width / 6, height / 5, width / 2, height / 2));
            if (!"Off".equalsIgnoreCase(subject)) {
                m.boxes.add(new LiveViewBox(1, width / 4, height / 3, width / 2, height / 2));
            }
            return m;
        }

        private static String titleFor(List<Option> opts, String cliVal) {
            for (Option o : opts) {
                if (o.cliValue.equalsIgnoreCase(cliVal)) {
                    return o.title;
                }
            }
            return cliVal;
        }
    }

    // ---- Typography Audit Helper (Zero Color Emojis) ----

    public static boolean containsColorEmoji(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        int i = 0;
        while (i < text.length()) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            if ((cp >= 0x1F300 && cp <= 0x1FAFF)
                    || (cp >= 0x2600 && cp <= 0x27BF)
                    || cp == 0xFE0F
                    || cp == 0x200D) {
                return true;
            }
        }
        return false;
    }

    // ---- Minimal Pure-Java RFC-8259 JSON Parser (Zero org.json / Android Dependency) ----

    private static String extractOutermostJsonObject(String text) {
        if (text == null) {
            return null;
        }
        int start = text.indexOf('{');
        if (start < 0) {
            return null;
        }
        int depth = 0;
        boolean inString = false;
        boolean escape = false;
        for (int i = start; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inString) {
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '"') {
                inString = true;
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return text.substring(start, i + 1);
                }
            }
        }
        return null;
    }

    private static Object parseJsonValue(String src) {
        JsonReader r = new JsonReader(src);
        try {
            Object v = r.readValue();
            r.skipWs();
            return r.atEnd() ? v : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static final class JsonReader {
        private final String s;
        private int pos;

        JsonReader(String s) {
            this.s = s;
        }

        boolean atEnd() {
            return pos >= s.length();
        }

        void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object readValue() {
            skipWs();
            if (atEnd()) {
                throw new IllegalArgumentException("unexpected EOF");
            }
            char c = s.charAt(pos);
            if (c == '{') {
                return readObject();
            }
            if (c == '[') {
                return readArray();
            }
            if (c == '"') {
                return readString();
            }
            if (c == 't') {
                expectLiteral("true");
                return Boolean.TRUE;
            }
            if (c == 'f') {
                expectLiteral("false");
                return Boolean.FALSE;
            }
            if (c == 'n') {
                expectLiteral("null");
                return null;
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                return readNumber();
            }
            throw new IllegalArgumentException("unexpected token at " + pos);
        }

        private Map<String, Object> readObject() {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (!atEnd() && s.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWs();
                if (atEnd() || s.charAt(pos) != '"') {
                    throw new IllegalArgumentException("expected string key at " + pos);
                }
                String key = readString();
                skipWs();
                if (atEnd() || s.charAt(pos) != ':') {
                    throw new IllegalArgumentException("expected ':' at " + pos);
                }
                pos++;
                Object val = readValue();
                map.put(key, val);
                skipWs();
                if (atEnd()) {
                    throw new IllegalArgumentException("unterminated object");
                }
                char sep = s.charAt(pos++);
                if (sep == '}') {
                    return map;
                }
                if (sep != ',') {
                    throw new IllegalArgumentException("expected ',' or '}' at " + (pos - 1));
                }
            }
        }

        private List<Object> readArray() {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (!atEnd() && s.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(readValue());
                skipWs();
                if (atEnd()) {
                    throw new IllegalArgumentException("unterminated array");
                }
                char sep = s.charAt(pos++);
                if (sep == ']') {
                    return list;
                }
                if (sep != ',') {
                    throw new IllegalArgumentException("expected ',' or ']' at " + (pos - 1));
                }
            }
        }

        private String readString() {
            pos++; // '"'
            StringBuilder sb = new StringBuilder();
            while (!atEnd()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (atEnd()) {
                        throw new IllegalArgumentException("unterminated escape");
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (pos + 4 > s.length()) {
                                throw new IllegalArgumentException("short unicode escape");
                            }
                            String hex = s.substring(pos, pos + 4);
                            pos += 4;
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException e) {
                                throw new IllegalArgumentException("bad unicode escape: " + hex);
                            }
                            break;
                        default:
                            throw new IllegalArgumentException("bad escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("unterminated string");
        }

        private Number readNumber() {
            int start = pos;
            if (s.charAt(pos) == '-') {
                pos++;
            }
            if (atEnd() || s.charAt(pos) < '0' || s.charAt(pos) > '9') {
                throw new IllegalArgumentException("bad number at " + start);
            }
            while (!atEnd() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                pos++;
            }
            boolean isFloat = false;
            if (!atEnd() && s.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                while (!atEnd() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                    pos++;
                }
            }
            if (!atEnd() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (!atEnd() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) {
                    pos++;
                }
                while (!atEnd() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                    pos++;
                }
            }
            String token = s.substring(start, pos);
            try {
                if (isFloat) {
                    return Double.valueOf(token);
                }
                long lv = Long.parseLong(token);
                if (lv >= Integer.MIN_VALUE && lv <= Integer.MAX_VALUE) {
                    return Integer.valueOf((int) lv);
                }
                return Long.valueOf(lv);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("invalid number: " + token);
            }
        }

        private void expectLiteral(String lit) {
            if (!s.regionMatches(pos, lit, 0, lit.length())) {
                throw new IllegalArgumentException("expected " + lit + " at " + pos);
            }
            pos += lit.length();
        }
    }

    private static String getStr(Map<?, ?> m, String key, String fallback) {
        Object v = m.get(key);
        if (v instanceof String) {
            String s = ((String) v).trim();
            return s.isEmpty() ? fallback : s;
        }
        return fallback;
    }

    private static int getInt(Map<?, ?> m, String key, int fallback) {
        Object v = m.get(key);
        if (v instanceof Number) {
            return ((Number) v).intValue();
        }
        return fallback;
    }

    private static double getDouble(Map<?, ?> m, String key, double fallback) {
        Object v = m.get(key);
        if (v instanceof Number) {
            return ((Number) v).doubleValue();
        }
        return fallback;
    }

    private static boolean getBool(Map<?, ?> m, String key, boolean fallback) {
        Object v = m.get(key);
        if (v instanceof Boolean) {
            return ((Boolean) v).booleanValue();
        }
        return fallback;
    }

    private static int parseIntSafe(String s, int fallback) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static boolean isEmpty(String s) {
        return s == null || s.trim().isEmpty();
    }

    private static String trimToEmpty(String s) {
        return s == null ? "" : s.trim();
    }
}
