// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Nikon EXPEED 7 body geometry table, NOR danger-unit policy,
 * unpacked EG/LI image validator, and offline NKNREC.TXT builder
 * per docs/SAPP_RECOVERY_SPEC.md sections 1, 2, and 4.
 */
public final class ModelSpec {

    public static final int NAND_TOTAL_BLOCKS = 1024;
    public static final int NAND_PAGES_PER_BLOCK = 64;
    public static final int NAND_TOTAL_PHYS_PAGES = NAND_TOTAL_BLOCKS * NAND_PAGES_PER_BLOCK; // 65536
    public static final int NAND_PAGE_MAIN = 2048;
    public static final int NAND_PAGE_OOB = 64;
    public static final int NAND_PAGE_PHYS = NAND_PAGE_MAIN + NAND_PAGE_OOB; // 2112
    public static final int NAND_MAX_LOGICAL_PAGES = 861 * 64; // 55104
    public static final int NOR_TOTAL_BYTES = 128 * 1024 * 1024; // 0x08000000
    public static final int NOR_BOOT_END_DEFAULT = 0x00160000;
    public static final int NKNREC_MAX_BYTES = 1024;

    public static final ModelSpec Z8 = new ModelSpec(
            "Z8", 0x02, 0x840200000L,
            "CFexpress (Slot 1/B)",
            "ISO + AF-ON + Full Shutter (~2s on power-on)",
            0x10000, 2048, 0, 21, 22, 1431, 1432, 2047);

    public static final ModelSpec Z9 = new ModelSpec(
            "Z9", 0x01, 0x840200000L,
            "CFexpress Slot 1",
            "AF-ON + Vertical AF-ON + Full Shutter (unlock vertical lock)",
            0x20000, 1024, 0, 10, 11, 715, 716, 1023);

    public static final ModelSpec Z6III = new ModelSpec(
            "Z6III", 0x04, 0x840200000L,
            "CFexpress (Slot 1)",
            "ISO + AF-ON + Full Shutter (~2s on power-on)",
            0x20000, 1024, 0, 10, 11, 715, 716, 1023);

    public static final ModelSpec ZF = new ModelSpec(
            "Zf", 0x03, 0x840200000L,
            "SD (Slot 1)",
            "i + Delete + OK (~2s on power-on)",
            0x10000, 2048, 0, 21, 22, 1431, 1432, 2047);

    public static final ModelSpec Z5II = new ModelSpec(
            "Z5II", 0x07, 0x840200000L,
            "SD Slot 2",
            "Monitor Mode (M) + AF-ON + Full Shutter (~2s on power-on)",
            0x10000, 2048, 0, 21, 22, 1431, 1432, 2047);

    public static final ModelSpec Z50II = new ModelSpec(
            "Z50II", 0x05, 0x840200000L,
            "SD (Single Slot)",
            "Picture Control + AE-AF Lock + Full Shutter",
            0x10000, 2048, 0, 21, 22, 1431, 1432, 2047);

    public static final ModelSpec ZR = new ModelSpec(
            "ZR", 0x06, 0x800200000L,
            "CFexpress Only",
            "Top Fn1 + Front REC + Playback",
            0x20000, 1024, 0, 10, 11, 799, 800, 1023);

    public static final List<ModelSpec> ALL = Collections.unmodifiableList(
            Arrays.asList(Z8, Z9, Z6III, ZF, Z5II, Z50II, ZR));

    public final String name;
    public final int disc;
    public final long loadAddr;
    public final String cardSlot;
    public final String entryChord;
    public final int norUnitSize;
    public final int totalUnits;
    public final int bootStartUnit;
    public final int bootEndUnit;
    public final int egStartUnit;
    public final int egEndUnit;
    public final int tailStartUnit;
    public final int tailEndUnit;

    private ModelSpec(
            String name, int disc, long loadAddr, String cardSlot, String entryChord,
            int norUnitSize, int totalUnits,
            int bootStartUnit, int bootEndUnit,
            int egStartUnit, int egEndUnit,
            int tailStartUnit, int tailEndUnit) {
        this.name = name;
        this.disc = disc;
        this.loadAddr = loadAddr;
        this.cardSlot = cardSlot;
        this.entryChord = entryChord;
        this.norUnitSize = norUnitSize;
        this.totalUnits = totalUnits;
        this.bootStartUnit = bootStartUnit;
        this.bootEndUnit = bootEndUnit;
        this.egStartUnit = egStartUnit;
        this.egEndUnit = egEndUnit;
        this.tailStartUnit = tailStartUnit;
        this.tailEndUnit = tailEndUnit;
    }

    public int norTotalBytes() {
        return norUnitSize * totalUnits;
    }

    public int norBootEnd() {
        return (bootEndUnit + 1) * norUnitSize;
    }

    public int norEgEnd() {
        return (egEndUnit + 1) * norUnitSize;
    }

    public int egWindowBytes() {
        return norEgEnd() - norBootEnd();
    }

    public boolean isBootUnit(int unitIdx) {
        return unitIdx >= bootStartUnit && unitIdx <= bootEndUnit;
    }

    public boolean isEgUnit(int unitIdx) {
        return unitIdx >= egStartUnit && unitIdx <= egEndUnit;
    }

    public boolean isTailUnit(int unitIdx) {
        return unitIdx >= tailStartUnit && unitIdx <= tailEndUnit;
    }

    public static ModelSpec byName(String name) {
        if (name == null) {
            return null;
        }
        String trimmed = name.trim();
        for (ModelSpec m : ALL) {
            if (m.name.equalsIgnoreCase(trimmed)) {
                return m;
            }
        }
        return null;
    }

    public static ModelSpec byDisc(int disc) {
        int d = disc & 0xFF;
        for (ModelSpec m : ALL) {
            if (m.disc == d) {
                return m;
            }
        }
        return null;
    }

    public static String qualLabel(int qualLevel) {
        switch (qualLevel) {
            case 0: return "SIM";
            case 1: return "QEMU";
            case 2: return "HW";
            default: return "UNKNOWN(" + qualLevel + ")";
        }
    }

    public static final class ImageValidationResult {
        public final String kind;
        public final String modelName;
        public final int rawLength;
        public final int payloadLength;
        public final boolean trailerStripped;
        public final int crc16Xmodem;
        public final int crc32;
        public final String sha256Hex;
        public final int firstWordLE;
        public final byte[] payload;

        public ImageValidationResult(
                String kind, String modelName, int rawLength, int payloadLength,
                boolean trailerStripped, int crc16Xmodem, int crc32,
                String sha256Hex, int firstWordLE, byte[] payload) {
            this.kind = kind;
            this.modelName = modelName;
            this.rawLength = rawLength;
            this.payloadLength = payloadLength;
            this.trailerStripped = trailerStripped;
            this.crc16Xmodem = crc16Xmodem;
            this.crc32 = crc32;
            this.sha256Hex = sha256Hex;
            this.firstWordLE = firstWordLE;
            this.payload = payload;
        }

        public String formatSummary() {
            return String.format(
                    Locale.US,
                    "Kind: %s (%s)\nRaw: %d B | Payload: %d B%s\nFirst Word (LE): %s\nCRC-16-XMODEM: 0x%04X | CRC-32: %s\nSHA-256: %s",
                    kind,
                    modelName != null ? modelName : "generic",
                    rawLength,
                    payloadLength,
                    trailerStripped ? " (2B CRC-16 trailer stripped)" : "",
                    NknsFrame.hexU32(firstWordLE),
                    crc16Xmodem & 0xFFFF,
                    NknsFrame.hexU32(crc32),
                    sha256Hex);
        }
    }

    private static void checkNotEncryptedOrOversized(byte[] raw) {
        if (raw == null || raw.length == 0) {
            throw new IllegalArgumentException("Image is empty");
        }
        if (raw.length >= NOR_TOTAL_BYTES) {
            throw new IllegalArgumentException("Image exceeds 128 MiB limit: " + raw.length + " B");
        }
        // Reject new-E7 encrypted update outer container (32B ASCII space padding at offset 0x260).
        if (raw.length >= 0x280) {
            boolean allSpaces = true;
            for (int i = 0x260; i < 0x280; i++) {
                if (raw[i] != 0x20) {
                    allSpaces = false;
                    break;
                }
            }
            if (allSpaces) {
                throw new IllegalArgumentException("Encrypted update container detected (32B space padding at 0x260); unpack EG/LI first");
            }
        }
    }

    private static boolean startsWithNisi(byte[] data) {
        return data.length >= 4
                && data[0] == 'N'
                && data[1] == 'I'
                && data[2] == 'S'
                && data[3] == 'I';
    }

    /**
     * Validates an unpacked EG (Main RTOS) image for NOR 0x160000+ per SAPP_RECOVERY_SPEC section 2.
     */
    public static ImageValidationResult validateEG(ModelSpec model, byte[] raw) {
        if (model == null) {
            throw new IllegalArgumentException("Target model not specified");
        }
        checkNotEncryptedOrOversized(raw);
        if (raw.length < 4) {
            throw new IllegalArgumentException("EG image shorter than 4 bytes");
        }
        if (startsWithNisi(raw)) {
            throw new IllegalArgumentException("NISI header detected: this is a Linux (LI) volume, not an EG NOR image");
        }

        int payloadLen = raw.length;
        boolean trailerStripped = false;
        if (raw.length >= 6) {
            int calc = NknsFrame.crc16Xmodem(raw, 0, raw.length - 2);
            int trailer = ((raw[raw.length - 2] & 0xFF) << 8) | (raw[raw.length - 1] & 0xFF);
            if (calc == trailer) {
                payloadLen = raw.length - 2;
                trailerStripped = true;
            }
        }

        if (payloadLen <= 0 || payloadLen > model.egWindowBytes()) {
            throw new IllegalArgumentException(String.format(
                    Locale.US,
                    "EG payload exceeds %s writable window (%d B > %d B)",
                    model.name, payloadLen, model.egWindowBytes()));
        }

        int firstWord = NknsFrame.getU32LE(raw, 0);
        if (firstWord == 0x00000000 || firstWord == 0xFFFFFFFF) {
            throw new IllegalArgumentException("Invalid AArch64 entry word: " + NknsFrame.hexU32(firstWord));
        }
        int op0 = (firstWord >>> 25) & 0x0F;
        if (op0 == 0 || op0 == 1 || op0 == 3) {
            throw new IllegalArgumentException(
                    "First word in unallocated AArch64 encoding group (op0=" + op0 + ", insn=" + NknsFrame.hexU32(firstWord)
                            + "); likely encrypted or non-EG image");
        }

        byte[] payload = trailerStripped ? Arrays.copyOf(raw, payloadLen) : Arrays.copyOf(raw, raw.length);
        int crc16 = NknsFrame.crc16Xmodem(payload, 0, payload.length);
        int crc32 = NknsFrame.crc32(payload, 0, payload.length);
        String sha256Hex = NknsFrame.toHex(NknsFrame.sha256(payload, 0, payload.length));
        return new ImageValidationResult(
                "EG", model.name, raw.length, payload.length,
                trailerStripped, crc16, crc32, sha256Hex, firstWord, payload);
    }

    /**
     * Validates an unpacked LI (Linux NISI) volume for NAND logical LPN 0+ per SAPP_RECOVERY_SPEC section 2.
     */
    public static ImageValidationResult validateLI(byte[] raw) {
        checkNotEncryptedOrOversized(raw);
        if (raw.length < NAND_PAGE_MAIN) {
            throw new IllegalArgumentException("LI image smaller than 1 page (2048 B)");
        }
        if (!startsWithNisi(raw)) {
            throw new IllegalArgumentException("LI image missing ASCII \"NISI\" header");
        }

        int rem = raw.length % NAND_PAGE_MAIN;
        int payloadLen;
        boolean trailerStripped;
        if (rem == 0) {
            payloadLen = raw.length;
            trailerStripped = false;
        } else if (rem == 2) {
            int calc = NknsFrame.crc16Xmodem(raw, 0, raw.length - 2);
            int trailer = ((raw[raw.length - 2] & 0xFF) << 8) | (raw[raw.length - 1] & 0xFF);
            if (calc != trailer) {
                throw new IllegalArgumentException(String.format(
                        Locale.US,
                        "LI 2B CRC-16-XMODEM mismatch: calc 0x%04X != trailer 0x%04X",
                        calc, trailer));
            }
            payloadLen = raw.length - 2;
            trailerStripped = true;
        } else {
            throw new IllegalArgumentException(
                    "LI image length must be a multiple of 2048 B (plus optional 2B CRC-16), remainder: " + rem);
        }

        int logicalPages = payloadLen / NAND_PAGE_MAIN;
        if (logicalPages <= 0 || logicalPages > NAND_MAX_LOGICAL_PAGES) {
            throw new IllegalArgumentException(String.format(
                    Locale.US,
                    "LI logical page count exceeds managed NAND capacity (%d > %d)",
                    logicalPages, NAND_MAX_LOGICAL_PAGES));
        }

        byte[] payload = trailerStripped ? Arrays.copyOf(raw, payloadLen) : Arrays.copyOf(raw, raw.length);
        int crc16 = NknsFrame.crc16Xmodem(payload, 0, payload.length);
        int crc32 = NknsFrame.crc32(payload, 0, payload.length);
        String sha256Hex = NknsFrame.toHex(NknsFrame.sha256(payload, 0, payload.length));
        int firstWord = NknsFrame.getU32LE(payload, 0);
        return new ImageValidationResult(
                "LI", "EXPEED 7 NAND", raw.length, payload.length,
                trailerStripped, crc16, crc32, sha256Hex, firstWord, payload);
    }

    /**
     * Builds the fail-safe offline card recovery manifest NKNREC.TXT per SAPP_RECOVERY_SPEC section 4.
     */
    public static String buildOfflineManifest(ModelSpec model, String imageFileName, String sha256Hex) {
        if (model == null) {
            throw new IllegalArgumentException("Target model not specified");
        }
        if (imageFileName == null || imageFileName.isEmpty() || imageFileName.length() > 60) {
            throw new IllegalArgumentException("Invalid IMAGE filename");
        }
        for (int i = 0; i < imageFileName.length(); i++) {
            char c = imageFileName.charAt(i);
            if (c < 0x21 || c > 0x7E || c == '/' || c == '\\' || c == ':') {
                throw new IllegalArgumentException("IMAGE filename must be root printable ASCII: " + imageFileName);
            }
        }
        if (sha256Hex == null || sha256Hex.length() != 64) {
            throw new IllegalArgumentException("SHA256 must be 64 lowercase hex characters");
        }
        String normSha = sha256Hex.toLowerCase(Locale.US);
        for (int i = 0; i < 64; i++) {
            char c = normSha.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                throw new IllegalArgumentException("SHA256 contains non-hex characters: " + sha256Hex);
            }
        }

        String text = "NKNREC=1\n"
                + "MODEL=" + model.name + "\n"
                + "ACTION=FLASH_EG\n"
                + "IMAGE=" + imageFileName + "\n"
                + "SHA256=" + normSha + "\n";
        byte[] bytes = text.getBytes(StandardCharsets.US_ASCII);
        if (bytes.length > NKNREC_MAX_BYTES) {
            throw new IllegalArgumentException("NKNREC.TXT exceeds 1024 byte limit");
        }
        return text;
    }

    /**
     * Builds the zero-USB autonomous SD-card backup trigger NKNBKP.TXT.
     */
    public static String buildAutoBackupTrigger(
            String modelName, String scope, int maxNorBytes, int maxNandPages, boolean autoRename) {
        String normScope = scope == null ? "NAND" : scope.trim().toUpperCase(Locale.US);
        if (!normScope.equals("NAND") && !normScope.equals("NAND_PHYS")
                && !normScope.equals("NAND_LOGICAL") && !normScope.equals("NOR")
                && !normScope.equals("ALL")) {
            throw new IllegalArgumentException("Unsupported backup scope: " + scope);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("NKNBKP=1\n");
        if (modelName != null && !modelName.trim().isEmpty()) {
            sb.append("MODEL=").append(modelName.trim()).append('\n');
        }
        sb.append("SCOPE=").append(normScope).append('\n');
        if (maxNorBytes > 0) {
            sb.append("NOR_BYTES=").append(maxNorBytes).append('\n');
        }
        if (maxNandPages > 0) {
            sb.append("NAND_PAGES=").append(maxNandPages).append('\n');
        }
        sb.append("AUTO_RENAME=").append(autoRename ? "1" : "0").append('\n');
        return sb.toString();
    }

    /**
     * Patches the 1-byte model discriminator at header offset 0x1525 on a bundled
     * read-only generic SAPP template (generic-cfb, generic-cfb-lo, generic-sd)
     * without recompiling firmware.
     */
    public static byte[] patchCustomSapp(byte[] template, int disc) {
        if (disc < 0x01 || disc > 0xFF) {
            throw new IllegalArgumentException("Model discriminator must be in 0x01..0xFF");
        }
        if (template == null || template.length < 0x1604 || (template.length & 0xFFF) != 0) {
            throw new IllegalArgumentException("SAPP template must be >= 0x1604 bytes and 4096B aligned");
        }
        int branch = NknsFrame.getU32LE(template, 0);
        if (branch != 0x14000580) {
            throw new IllegalArgumentException("Invalid SAPP entry branch: " + NknsFrame.hexU32(branch));
        }
        if (template[0x1510] != 'S' || template[0x1511] != 'A'
                || template[0x1512] != 'P' || template[0x1513] != 'P') {
            throw new IllegalArgumentException("Missing SAPP magic at offset 0x1510");
        }
        if ((template[0x1524] & 0xFF) != 0x04) {
            throw new IllegalArgumentException("Invalid SAPP version byte at 0x1524");
        }
        byte[] out = Arrays.copyOf(template, template.length);
        out[0x1525] = (byte) (disc & 0xFF);
        return out;
    }
}
