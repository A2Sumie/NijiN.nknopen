// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Standalone host JVM test runner for the pure-Java NKNS v1 protocol,
 * EXPEED 7 model/image validation, and MockNknsTransport integration.
 * Zero external test library dependencies.
 */
public final class NknsProtocolTest {

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testCrc16XmodemAndFrameRoundTrip();
        testFrameCorruptionAndStreamingResync();
        testModelSpecGeometryAndOfflineManifest();
        testImageValidationEgAndLi();
        testClientRpcAndBackupAll();
        testFlashEgAndDangerUnitProtection();
        testMemReadMappedAndFaultTrapped();
        testCancellation();
        testCardBackupAndCustomSapp();
        passed += Z8CamControllerTest.runAll();
        System.out.println("ALL HOST JVM TESTS PASSED (" + passed + " suites)");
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

    private static void testCrc16XmodemAndFrameRoundTrip() throws Exception {
        byte[] vec = "123456789".getBytes(StandardCharsets.US_ASCII);
        checkEquals(0x31C3, NknsFrame.crc16Xmodem(vec, 0, vec.length), "CRC-16-XMODEM standard test vector");

        byte[] payload = new byte[] { 0x01, 0x23, 0x45, 0x67, (byte) 0x89, (byte) 0xAB, (byte) 0xCD, (byte) 0xEF };
        NknsFrame orig = new NknsFrame(NknsFrame.FLAG_RESP | NknsFrame.FLAG_MORE, NknsFrame.OP_NOR_READ, 42, payload);
        byte[] wire = orig.encode();
        checkEquals(NknsFrame.HEADER_SIZE + payload.length + NknsFrame.TRAILER_SIZE, wire.length, "wire frame length");
        checkEquals('N', (char) wire[0], "magic 0");
        checkEquals('K', (char) wire[1], "magic 1");
        checkEquals('N', (char) wire[2], "magic 2");
        checkEquals('S', (char) wire[3], "magic 3");

        NknsFrame decoded = NknsFrame.decode(wire);
        checkEquals(NknsFrame.VERSION, decoded.version, "version");
        checkEquals(NknsFrame.FLAG_RESP | NknsFrame.FLAG_MORE, decoded.flags, "flags");
        checkEquals(NknsFrame.OP_NOR_READ, decoded.opcode, "opcode");
        checkEquals(42, decoded.seq, "seq");
        check(Arrays.equals(payload, decoded.payload), "payload bytes match");
        passed++;
        System.out.println("[PASS] testCrc16XmodemAndFrameRoundTrip");
    }

    private static void testFrameCorruptionAndStreamingResync() throws Exception {
        byte[] payload = "HELLO_NKNS".getBytes(StandardCharsets.US_ASCII);
        NknsFrame orig = new NknsFrame(NknsFrame.FLAG_RESP, NknsFrame.OP_HELLO, 7, payload);
        byte[] wire = orig.encode();

        // Flip 1 bit in payload -> must throw FrameFormatException
        byte[] bad = Arrays.copyOf(wire, wire.length);
        bad[NknsFrame.HEADER_SIZE] ^= 0x01;
        boolean threw = false;
        try {
            NknsFrame.decode(bad);
        } catch (NknsFrame.FrameFormatException expected) {
            threw = true;
        }
        check(threw, "corrupted payload must fail CRC-32 decode");

        // Streaming resync past leading UART noise + tricky "NKNK" partial prefix, reading 1 byte at a time
        ByteArrayOutputStream streamBytes = new ByteArrayOutputStream();
        streamBytes.write("BOOT LOG: NKNKN".getBytes(StandardCharsets.US_ASCII));
        streamBytes.write(wire);
        final byte[] rawStream = streamBytes.toByteArray();

        ByteStreamTransport trickle = new ByteStreamTransport() {
            int pos = 0;

            @Override
            public int read(byte[] buf, int off, int len, int timeoutMs) {
                if (pos >= rawStream.length) {
                    return -1;
                }
                buf[off] = rawStream[pos++];
                return 1;
            }

            @Override
            public void write(byte[] buf, int off, int len, int timeoutMs) {
            }

            @Override
            public void close() {
            }

            @Override
            public String describe() {
                return "trickle";
            }
        };

        NknsFrame synced = NknsFrame.readFrame(trickle, 2000);
        checkEquals(NknsFrame.OP_HELLO, synced.opcode, "resynced opcode");
        checkEquals(7, synced.seq, "resynced seq");
        check(Arrays.equals(payload, synced.payload), "resynced payload");
        passed++;
        System.out.println("[PASS] testFrameCorruptionAndStreamingResync");
    }

    private static void testModelSpecGeometryAndOfflineManifest() {
        checkEquals(7, ModelSpec.ALL.size(), "all 7 EXPEED 7 models");
        for (ModelSpec m : ModelSpec.ALL) {
            checkEquals(128 * 1024 * 1024, m.norTotalBytes(), m.name + " NOR total 128 MiB");
            checkEquals(0x160000, m.norBootEnd(), m.name + " BootFW end 0x160000");
            check(m.isBootUnit(0), m.name + " unit 0 is boot");
            check(m.isBootUnit(m.bootEndUnit), m.name + " bootEndUnit is boot");
            check(m.isEgUnit(m.egStartUnit), m.name + " egStartUnit is EG");
            check(m.isTailUnit(m.tailStartUnit), m.name + " tailStartUnit is tail");
            check(ModelSpec.byName(m.name) == m, m.name + " lookup byName");
            check(ModelSpec.byDisc(m.disc) == m, m.name + " lookup byDisc");
        }
        checkEquals(0x6400000, ModelSpec.ZR.norEgEnd(), "ZR EG window ends at 0x6400000");
        checkEquals(0x800200000L, ModelSpec.ZR.loadAddr, "ZR load address");
        checkEquals(0x5980000, ModelSpec.Z8.norEgEnd(), "Z8 EG window ends at 0x5980000");

        String sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String txt = ModelSpec.buildOfflineManifest(ModelSpec.Z8, "EG_STOCK.BIN", sha);
        String expected = "NKNREC=1\nMODEL=Z8\nACTION=FLASH_EG\nIMAGE=EG_STOCK.BIN\nSHA256=" + sha + "\n";
        checkEquals(expected, txt, "NKNREC.TXT exact format");

        boolean rejectedPath = false;
        try {
            ModelSpec.buildOfflineManifest(ModelSpec.Z8, "../EG.BIN", sha);
        } catch (IllegalArgumentException e) {
            rejectedPath = true;
        }
        check(rejectedPath, "path separator in IMAGE rejected");
        passed++;
        System.out.println("[PASS] testModelSpecGeometryAndOfflineManifest");
    }

    private static void testImageValidationEgAndLi() {
        // Valid raw EG (valid AArch64 B +0x100 = 0x14000040)
        byte[] egRaw = new byte[4096];
        NknsFrame.putU32LE(egRaw, 0, 0x14000040);
        for (int i = 4; i < egRaw.length; i++) {
            egRaw[i] = (byte) (i * 31 + 7);
        }
        ModelSpec.ImageValidationResult res1 = ModelSpec.validateEG(ModelSpec.Z8, egRaw);
        check(!res1.trailerStripped, "raw EG has no trailer stripped");
        checkEquals(4096, res1.payloadLength, "raw EG payload length");

        // EG with 2-byte big-endian CRC-16-XMODEM trailer
        int crc16 = NknsFrame.crc16Xmodem(egRaw, 0, egRaw.length);
        byte[] egWithTrailer = Arrays.copyOf(egRaw, egRaw.length + 2);
        egWithTrailer[egRaw.length] = (byte) ((crc16 >>> 8) & 0xFF);
        egWithTrailer[egRaw.length + 1] = (byte) (crc16 & 0xFF);
        ModelSpec.ImageValidationResult res2 = ModelSpec.validateEG(ModelSpec.Z8, egWithTrailer);
        check(res2.trailerStripped, "CRC-16 trailer detected and stripped");
        checkEquals(4096, res2.payloadLength, "stripped EG payload length");
        checkEquals(res1.sha256Hex, res2.sha256Hex, "stripped EG sha256 matches raw EG");

        // Reject NISI in EG validator
        byte[] nisi = new byte[4096];
        nisi[0] = 'N'; nisi[1] = 'I'; nisi[2] = 'S'; nisi[3] = 'I';
        assertThrowsIllegalArg(() -> ModelSpec.validateEG(ModelSpec.Z8, nisi), "NISI rejected as EG");

        // Reject unallocated AArch64 op0=0 (0x00000001) and 0xFFFFFFFF
        byte[] badInsn = new byte[64];
        NknsFrame.putU32LE(badInsn, 0, 0x00000001);
        assertThrowsIllegalArg(() -> ModelSpec.validateEG(ModelSpec.Z8, badInsn), "unallocated AArch64 op0 rejected");
        NknsFrame.putU32LE(badInsn, 0, 0xFFFFFFFF);
        assertThrowsIllegalArg(() -> ModelSpec.validateEG(ModelSpec.Z8, badInsn), "0xFFFFFFFF rejected");

        // Reject encrypted outer container (32B ASCII space padding at 0x260)
        byte[] encrypted = Arrays.copyOf(egRaw, egRaw.length);
        Arrays.fill(encrypted, 0x260, 0x280, (byte) 0x20);
        assertThrowsIllegalArg(() -> ModelSpec.validateEG(ModelSpec.Z8, encrypted), "encrypted container rejected");

        // Valid LI raw and LI + 2B CRC-16 trailer
        ModelSpec.ImageValidationResult li1 = ModelSpec.validateLI(nisi);
        checkEquals("LI", li1.kind, "LI kind");
        check(!li1.trailerStripped, "raw LI no trailer");
        int liCrc16 = NknsFrame.crc16Xmodem(nisi, 0, nisi.length);
        byte[] nisiTrailer = Arrays.copyOf(nisi, nisi.length + 2);
        nisiTrailer[nisi.length] = (byte) ((liCrc16 >>> 8) & 0xFF);
        nisiTrailer[nisi.length + 1] = (byte) (liCrc16 & 0xFF);
        ModelSpec.ImageValidationResult li2 = ModelSpec.validateLI(nisiTrailer);
        check(li2.trailerStripped, "LI CRC-16 trailer stripped");
        checkEquals(li1.sha256Hex, li2.sha256Hex, "LI stripped sha256 matches");

        // Bad LI trailer rejected
        nisiTrailer[nisi.length + 1] ^= 0xFF;
        assertThrowsIllegalArg(() -> ModelSpec.validateLI(nisiTrailer), "bad LI CRC-16 trailer rejected");

        passed++;
        System.out.println("[PASS] testImageValidationEgAndLi");
    }

    private static void testClientRpcAndBackupAll() throws Exception {
        File tmpDir = Files.createTempDirectory("nknopen-android-test-").toFile();
        try (NknsClient client = new NknsClient(new MockNknsTransport(ModelSpec.Z8))) {
            NknsClient.HelloInfo h = client.hello();
            checkEquals("Z8", h.modelName, "hello modelName");
            checkEquals(0, h.qualLevel, "hello qualLevel SIM");
            checkEquals(128L * 1024 * 1024, h.norSize, "hello norSize");
            checkEquals(0x10000, h.norUnit, "hello norUnit");
            checkEquals(0x160000, h.norBootEnd, "hello norBootEnd");
            checkEquals(0x5980000, h.norEgEnd, "hello norEgEnd");
            checkEquals(1024, h.nandBlocks, "hello nandBlocks");
            checkEquals(64, h.nandPpb, "hello nandPpb");

            NknsClient.StatusInfo st = client.status();
            check(st.cardReady && st.nandReady, "status card & nand ready");

            NknsClient.NandInfo ni = client.nandInfo();
            check(ni.mounted, "nand mounted");
            checkEquals("NISI", ni.nisiMagic, "nand nisiMagic");
            checkEquals(42L, ni.sbSeq, "nand sbSeq");

            NknsClient.CardInfo ci = client.cardInfo();
            check(ci.ready && ci.fsType == 1, "card FAT32 ready");

            NknsClient.CardRecoveryResult crr = client.cardRunRecovery();
            checkEquals(NknsFrame.STATUS_OK, crr.status, "card recovery status OK");
            checkEquals(crr.bootCrcBefore, crr.bootCrcAfter, "card recovery boot CRC unchanged");

            // Full atomic backupAll with bounded slice (256 KiB NOR, 16 phys NAND pages, 16 logical NAND pages)
            NknsClient.BackupAllResult res = client.backupAll(tmpDir, 256 * 1024, 16, 16, null);
            check(res.norFile.exists() && res.norFile.length() == 256 * 1024, "nor_full.bin size");
            check(res.nandPhysFile.exists() && res.nandPhysFile.length() == 16L * 2112, "nand_phys.bin size");
            check(res.nandLogicalFile.exists() && res.nandLogicalFile.length() == 16L * 2048, "nand_logical.bin size");
            check(res.manifestFile.exists(), "backup_manifest.json exists");
            check(res.norDigest.deviceHashVerified, "NOR device hash verified");

            // Verify on-disk file hashes match reported digests & manifest JSON
            byte[] norDisk = readAll(res.norFile);
            byte[] physDisk = readAll(res.nandPhysFile);
            byte[] logDisk = readAll(res.nandLogicalFile);
            String manifest = new String(readAll(res.manifestFile), StandardCharsets.UTF_8);

            String norSha = NknsFrame.toHex(NknsFrame.sha256(norDisk));
            String physSha = NknsFrame.toHex(NknsFrame.sha256(physDisk));
            String logSha = NknsFrame.toHex(NknsFrame.sha256(logDisk));

            checkEquals(res.norDigest.sha256Hex, norSha, "nor_full.bin on-disk SHA-256");
            checkEquals(res.nandPhysDigest.sha256Hex, physSha, "nand_phys.bin on-disk SHA-256");
            checkEquals(res.nandLogicalDigest.sha256Hex, logSha, "nand_logical.bin on-disk SHA-256");
            check(manifest.contains("\"model\": \"Z8\""), "manifest has model");
            check(manifest.contains("\"qual_level\": 0"), "manifest has qual_level");
            check(manifest.contains("\"nand_sb_seq\": 42"), "manifest has nand_sb_seq");
            check(manifest.contains(norSha), "manifest contains NOR SHA-256");
            check(manifest.contains(physSha), "manifest contains NAND phys SHA-256");
            check(manifest.contains(logSha), "manifest contains NAND logical SHA-256");
            check(manifest.contains(res.bootVerify.bootSha256Hex), "manifest contains boot_sha256");

            // Check ANAND superblock signature at phys page 0 and NISI at logical page 0
            String sbSig = new String(physDisk, 0, 32, StandardCharsets.US_ASCII);
            checkEquals(".__ANAND_DEVICE_DRIVER_SIG_TJ__.", sbSig, "phys page 0 ANAND superblock");
            String nisiHdr = new String(logDisk, 0, 4, StandardCharsets.US_ASCII);
            checkEquals("NISI", nisiHdr, "logical LPN 0 NISI magic");
        } finally {
            deleteRecursive(tmpDir);
        }
        passed++;
        System.out.println("[PASS] testClientRpcAndBackupAll");
    }

    private static void testFlashEgAndDangerUnitProtection() throws Exception {
        try (NknsClient client = new NknsClient(new MockNknsTransport(ModelSpec.Z8))) {
            // 1. Positive flashEg across 2 units + non-4B-aligned tail + CRC-16-XMODEM trailer
            int payloadLen = 65536 + 777;
            byte[] payload = new byte[payloadLen];
            NknsFrame.putU32LE(payload, 0, 0x14000080); // valid AArch64 B +0x200
            for (int i = 4; i < payloadLen; i++) {
                payload[i] = (byte) ((i * 73 + 19) & 0xFF);
            }
            int crc16 = NknsFrame.crc16Xmodem(payload, 0, payload.length);
            byte[] egWithTrailer = Arrays.copyOf(payload, payload.length + 2);
            egWithTrailer[payload.length] = (byte) ((crc16 >>> 8) & 0xFF);
            egWithTrailer[payload.length + 1] = (byte) (crc16 & 0xFF);

            NknsClient.FlashEgResult res = client.flashEg("Z8", egWithTrailer, null);
            checkEquals(2, res.unitsWritten, "flashed 2 units");
            checkEquals(payloadLen, res.payloadBytes, "flashed payload bytes");
            checkEquals(res.bootCrcBefore, res.bootCrcAfter, "BootFW CRC-32 bit-exact invariant");
            checkEquals(res.tailCrcBefore, res.tailCrcAfter, "Tail CRC-32 bit-exact invariant");
            check(res.readbackVerified, "readback verified");

            // Spot-check flashed bytes directly via norRead
            byte[] headRead = client.norRead(0x160000, 256);
            check(Arrays.equals(Arrays.copyOf(payload, 256), headRead), "flashed EG head bytes match");

            // 2. Boot danger unit 0 and 21 MUST return DANGER_BLOCKED (3) even with ALLOW_TAIL_DANGER flag
            NknsClient.HashInfo u0 = client.norHash(0, 65536);
            assertNknsStatus(() -> client.norEraseUnit(0, u0.crc32, NknsFrame.NOR_FLAG_ALLOW_TAIL_DANGER),
                    NknsFrame.STATUS_DANGER_BLOCKED, "erase boot unit 0 blocked");
            NknsClient.HashInfo u21 = client.norHash(21 * 65536, 65536);
            assertNknsStatus(() -> client.norEraseUnit(21, u21.crc32, 0),
                    NknsFrame.STATUS_DANGER_BLOCKED, "erase boot unit 21 blocked");
            assertNknsStatus(() -> client.norProgramPage(0x000000, new byte[] { 1, 2, 3, 4 }, 0),
                    NknsFrame.STATUS_DANGER_BLOCKED, "program boot unit 0 blocked");

            // 3. Tail danger unit 1432 blocked without ALLOW_TAIL_DANGER
            NknsClient.HashInfo uTail = client.norHash(1432 * 65536, 65536);
            assertNknsStatus(() -> client.norEraseUnit(1432, uTail.crc32, 0),
                    NknsFrame.STATUS_DANGER_BLOCKED, "erase tail unit without flag blocked");

            // 4. Wrong live CRC on EG unit 22 rejected with CRC_MISMATCH
            assertNknsStatus(() -> client.norEraseUnit(22, 0x12345678, 0),
                    NknsFrame.STATUS_CRC_MISMATCH, "erase wrong live_unit_crc32 rejected");

            // 5. Real NOR AND-only physics: trying to flip 0 -> 1 without erasing fails VERIFY_FAILED
            byte[] ones = new byte[] { (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF };
            assertNknsStatus(() -> client.norProgramPage(0x160000, ones, 0),
                    NknsFrame.STATUS_VERIFY_FAILED, "0->1 program without erase fails verify");
        }
        passed++;
        System.out.println("[PASS] testFlashEgAndDangerUnitProtection");
    }

    private static void testMemReadMappedAndFaultTrapped() throws Exception {
        try (NknsClient client = new NknsClient(new MockNknsTransport(ModelSpec.Z8))) {
            // Mapped SNOR XIP DAC read matches NOR_READ(0, 64)
            byte[] xip = client.memRead(0x4000_0000L, 64);
            byte[] nor = client.norRead(0, 64);
            check(Arrays.equals(nor, xip), "MEM_READ XIP window matches NOR_READ");

            // Unmapped address triggers FAULT_TRAPPED with esr/far/elr
            boolean trapped = false;
            try {
                client.memRead(0x0000_0000_DEAD_BEE0L, 16);
            } catch (NknsClient.NknsException ex) {
                checkEquals(NknsFrame.STATUS_FAULT_TRAPPED, ex.statusCode, "FAULT_TRAPPED status code");
                check(ex.hasFaultRegisters, "fault registers parsed");
                checkEquals(0x0000_0000_DEAD_BEE0L, ex.faultFar, "fault FAR matches address");
                check(ex.faultEsr != 0L && ex.faultElr != 0L, "fault ESR & ELR populated");
                trapped = true;
            }
            check(trapped, "unmapped MEM_READ trapped");
        }
        passed++;
        System.out.println("[PASS] testMemReadMappedAndFaultTrapped");
    }

    private static void testCancellation() throws Exception {
        try (NknsClient client = new NknsClient(new MockNknsTransport(ModelSpec.Z8))) {
            AtomicBoolean cancel = new AtomicBoolean(true);
            boolean cancelled = false;
            try {
                client.backupNor(new ByteArrayOutputStream(), 65536, null, cancel);
            } catch (NknsClient.CancelledException ex) {
                cancelled = true;
            }
            check(cancelled, "backupNor honors cancellation flag");
        }
        passed++;
        System.out.println("[PASS] testCancellation");
    }

    private static void testCardBackupAndCustomSapp() throws Exception {
        try (NknsClient client = new NknsClient(new MockNknsTransport(ModelSpec.Z8))) {
            NknsClient.CardBackupResult res = client.cardBackup(NknsFrame.CARD_BACKUP_ALL, 65536, 8);
            checkEquals(NknsFrame.STATUS_OK, res.status, "cardBackup status OK");
            checkEquals(NknsFrame.CARD_BACKUP_ALL, res.scopeDone, "cardBackup scopeDone ALL");
            checkEquals(65536L, res.norBytes, "cardBackup norBytes");
            checkEquals(8, res.nandPhysPages, "cardBackup nandPhysPages");
            checkEquals(8, res.nandLogPages, "cardBackup nandLogPages");
            check(res.bootCrc32 != 0 && res.tailCrc32 != 0, "cardBackup boot/tail CRCs populated");
        }

        String bkpTxt = ModelSpec.buildAutoBackupTrigger("Z8", "nand", 0, 16, true);
        check(bkpTxt.contains("NKNBKP=1\n"), "NKNBKP header");
        check(bkpTxt.contains("MODEL=Z8\n"), "NKNBKP model");
        check(bkpTxt.contains("SCOPE=NAND\n"), "NKNBKP scope");
        check(bkpTxt.contains("NAND_PAGES=16\n"), "NKNBKP nand pages");
        check(bkpTxt.contains("AUTO_RENAME=1\n"), "NKNBKP auto rename");

        byte[] tmpl = new byte[0x2000];
        NknsFrame.putU32LE(tmpl, 0, 0x14000580);
        NknsFrame.putU64LE(tmpl, 0x1500, 0x840200000L);
        tmpl[0x1510] = 'S'; tmpl[0x1511] = 'A'; tmpl[0x1512] = 'P'; tmpl[0x1513] = 'P';
        tmpl[0x1524] = 0x04;
        tmpl[0x1525] = 0x08;
        byte[] patched = ModelSpec.patchCustomSapp(tmpl, 0x0B);
        checkEquals(0x0B, patched[0x1525] & 0xFF, "patched disc byte 0x1525");
        checkEquals(0x08, tmpl[0x1525] & 0xFF, "template unchanged");
        assertThrowsIllegalArg(() -> ModelSpec.patchCustomSapp(tmpl, 0x00), "reject disc 0x00");

        passed++;
        System.out.println("[PASS] testCardBackupAndCustomSapp");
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

    private static void assertNknsStatus(ThrowingAction action, int expectedStatus, String msg) {
        boolean threw = false;
        try {
            action.run();
        } catch (NknsClient.NknsException e) {
            checkEquals(expectedStatus, e.statusCode, msg + " (got " + e.statusName + ")");
            threw = true;
        } catch (Exception e) {
            throw new AssertionError(msg + ": unexpected exception " + e, e);
        }
        check(threw, msg);
    }

    private static byte[] readAll(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = fis.read(buf)) >= 0) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) {
            return;
        }
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) {
                deleteRecursive(c);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }
}
