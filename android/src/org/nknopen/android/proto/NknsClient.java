// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.CRC32;

/**
 * Full NKNS v1 RPC client with streaming NOR/NAND backup, atomic backup bundle
 * generation, and BootFW-protected EG flashing per docs/SAPP_RECOVERY_SPEC.md.
 */
public final class NknsClient implements Closeable {

    public static final int DEFAULT_TIMEOUT_MS = 10_000;
    public static final int HASH_TIMEOUT_MS = 60_000;
    public static final int ERASE_TIMEOUT_MS = 30_000;
    public static final int CARD_BACKUP_TIMEOUT_MS = 600_000;
    public static final int NOR_READ_CHUNK = 4096;
    public static final int NOR_READ_FAST_CHUNK = 16384;
    public static final int NAND_PHYS_MULTI_MAX = 8;
    public static final int NAND_LOGICAL_MULTI_MAX = 8;
    public static final int NOR_PROGRAM_CHUNK = 256;

    private final ByteStreamTransport transport;
    private int nextSeq = 1;

    public NknsClient(ByteStreamTransport transport) {
        if (transport == null) {
            throw new IllegalArgumentException("transport must not be null");
        }
        this.transport = transport;
    }

    public String describeTransport() {
        return transport.describe();
    }

    @Override
    public void close() throws IOException {
        transport.close();
    }

    public interface ProgressListener {
        void onProgress(String phase, long doneBytes, long totalBytes, String detail);
    }

    public static final class CancelledException extends IOException {
        private static final long serialVersionUID = 1L;

        public CancelledException(String message) {
            super(message);
        }
    }

    public static final class NknsException extends IOException {
        private static final long serialVersionUID = 1L;

        public final int statusCode;
        public final String statusName;
        public final String detail;
        public final boolean hasFaultRegisters;
        public final long faultEsr;
        public final long faultFar;
        public final long faultElr;

        public NknsException(int statusCode, String detail) {
            this(statusCode, detail, false, 0L, 0L, 0L);
        }

        public NknsException(
                int statusCode, String detail,
                boolean hasFaultRegisters, long faultEsr, long faultFar, long faultElr) {
            super("NKNS error " + NknsFrame.statusName(statusCode) + " (" + statusCode + "): " + detail);
            this.statusCode = statusCode;
            this.statusName = NknsFrame.statusName(statusCode);
            this.detail = detail;
            this.hasFaultRegisters = hasFaultRegisters;
            this.faultEsr = faultEsr;
            this.faultFar = faultFar;
            this.faultElr = faultElr;
        }
    }

    public static final class HelloInfo {
        public final int modelDisc;
        public final String modelName;
        public final int qualLevel;
        public final String qualLabel;
        public final int capsLo;
        public final int capsHi;
        public final long norSize;
        public final int norUnit;
        public final int norBootEnd;
        public final int norEgEnd;
        public final int nandBlocks;
        public final int nandPpb;
        public final String buildTag;

        public HelloInfo(
                int modelDisc, int qualLevel, int capsLo, int capsHi,
                long norSize, int norUnit, int norBootEnd, int norEgEnd,
                int nandBlocks, int nandPpb, String buildTag) {
            this.modelDisc = modelDisc & 0xFF;
            ModelSpec spec = ModelSpec.byDisc(this.modelDisc);
            this.modelName = spec != null ? spec.name : String.format(Locale.US, "DISC_0x%02X", this.modelDisc);
            this.qualLevel = qualLevel & 0xFF;
            this.qualLabel = ModelSpec.qualLabel(this.qualLevel);
            this.capsLo = capsLo & 0xFFFF;
            this.capsHi = capsHi;
            this.norSize = norSize;
            this.norUnit = norUnit;
            this.norBootEnd = norBootEnd;
            this.norEgEnd = norEgEnd;
            this.nandBlocks = nandBlocks;
            this.nandPpb = nandPpb;
            this.buildTag = buildTag;
        }

        public int totalNandPhysPages() {
            return nandBlocks * nandPpb;
        }
    }

    public static final class StatusInfo {
        public final int lastErr;
        public final int bootCrc32;
        public final int norErases;
        public final int norPrograms;
        public final boolean cardReady;
        public final boolean nandReady;

        public StatusInfo(int lastErr, int bootCrc32, int norErases, int norPrograms,
                          boolean cardReady, boolean nandReady) {
            this.lastErr = lastErr;
            this.bootCrc32 = bootCrc32;
            this.norErases = norErases;
            this.norPrograms = norPrograms;
            this.cardReady = cardReady;
            this.nandReady = nandReady;
        }
    }

    public static final class HashInfo {
        public final int crc32;
        public final byte[] sha256;
        public final String sha256Hex;

        public HashInfo(int crc32, byte[] sha256) {
            this.crc32 = crc32;
            this.sha256 = sha256;
            this.sha256Hex = NknsFrame.toHex(sha256);
        }
    }

    public static final class EraseResult {
        public final int unitIdx;
        public final boolean erasedOk;

        public EraseResult(int unitIdx, boolean erasedOk) {
            this.unitIdx = unitIdx;
            this.erasedOk = erasedOk;
        }
    }

    public static final class ProgramResult {
        public final int offset;
        public final int writtenLen;
        public final int readbackCrc32;

        public ProgramResult(int offset, int writtenLen, int readbackCrc32) {
            this.offset = offset;
            this.writtenLen = writtenLen;
            this.readbackCrc32 = readbackCrc32;
        }
    }

    public static final class BootVerifyInfo {
        public final int bootCrc32;
        public final byte[] bootSha256;
        public final String bootSha256Hex;
        public final int tailCrc32;

        public BootVerifyInfo(int bootCrc32, byte[] bootSha256, int tailCrc32) {
            this.bootCrc32 = bootCrc32;
            this.bootSha256 = bootSha256;
            this.bootSha256Hex = NknsFrame.toHex(bootSha256);
            this.tailCrc32 = tailCrc32;
        }
    }

    public static final class NandInfo {
        public final boolean mounted;
        public final int totalBlocks;
        public final int logicalPages;
        public final int mappedPages;
        public final long sbSeq;
        public final String nisiMagic;

        public NandInfo(boolean mounted, int totalBlocks, int logicalPages, int mappedPages,
                        long sbSeq, String nisiMagic) {
            this.mounted = mounted;
            this.totalBlocks = totalBlocks;
            this.logicalPages = logicalPages;
            this.mappedPages = mappedPages;
            this.sbSeq = sbSeq;
            this.nisiMagic = nisiMagic;
        }
    }

    public static final class CardInfo {
        public final boolean ready;
        public final long partLba;
        public final long partSectors;
        public final int fsType;

        public CardInfo(boolean ready, long partLba, long partSectors, int fsType) {
            this.ready = ready;
            this.partLba = partLba;
            this.partSectors = partSectors;
            this.fsType = fsType;
        }

        public String fsName() {
            if (fsType == 1) {
                return "FAT32";
            }
            if (fsType == 2) {
                return "exFAT";
            }
            if (fsType == 0) {
                return "NONE";
            }
            return "TYPE(" + fsType + ")";
        }
    }

    public static final class CardRecoveryResult {
        public final int status;
        public final int unitsWritten;
        public final int bootCrcBefore;
        public final int bootCrcAfter;
        public final String egSha256Hex;

        public CardRecoveryResult(int status, int unitsWritten, int bootCrcBefore,
                                  int bootCrcAfter, byte[] egSha256) {
            this.status = status;
            this.unitsWritten = unitsWritten;
            this.bootCrcBefore = bootCrcBefore;
            this.bootCrcAfter = bootCrcAfter;
            this.egSha256Hex = NknsFrame.toHex(egSha256);
        }
    }

    public static final class CardBackupResult {
        public final int status;
        public final int scopeDone;
        public final long norBytes;
        public final int norCrc32;
        public final int nandPhysPages;
        public final int nandPhysCrc32;
        public final int nandLogPages;
        public final int nandLogCrc32;
        public final int bootCrc32;
        public final int tailCrc32;

        public CardBackupResult(
                int status, int scopeDone,
                long norBytes, int norCrc32,
                int nandPhysPages, int nandPhysCrc32,
                int nandLogPages, int nandLogCrc32,
                int bootCrc32, int tailCrc32) {
            this.status = status;
            this.scopeDone = scopeDone;
            this.norBytes = norBytes;
            this.norCrc32 = norCrc32;
            this.nandPhysPages = nandPhysPages;
            this.nandPhysCrc32 = nandPhysCrc32;
            this.nandLogPages = nandLogPages;
            this.nandLogCrc32 = nandLogCrc32;
            this.bootCrc32 = bootCrc32;
            this.tailCrc32 = tailCrc32;
        }
    }

    public static final class StreamDigest {
        public final long bytes;
        public final int crc32;
        public final String sha256Hex;
        public final boolean deviceHashVerified;

        public StreamDigest(long bytes, int crc32, String sha256Hex, boolean deviceHashVerified) {
            this.bytes = bytes;
            this.crc32 = crc32;
            this.sha256Hex = sha256Hex;
            this.deviceHashVerified = deviceHashVerified;
        }
    }

    public static final class BackupAllResult {
        public final File outDir;
        public final File norFile;
        public final File nandPhysFile;
        public final File nandLogicalFile;
        public final File manifestFile;
        public final HelloInfo hello;
        public final BootVerifyInfo bootVerify;
        public final NandInfo nandInfo;
        public final StreamDigest norDigest;
        public final StreamDigest nandPhysDigest;
        public final StreamDigest nandLogicalDigest;
        public final String manifestJson;

        public BackupAllResult(
                File outDir, File norFile, File nandPhysFile, File nandLogicalFile, File manifestFile,
                HelloInfo hello, BootVerifyInfo bootVerify, NandInfo nandInfo,
                StreamDigest norDigest, StreamDigest nandPhysDigest, StreamDigest nandLogicalDigest,
                String manifestJson) {
            this.outDir = outDir;
            this.norFile = norFile;
            this.nandPhysFile = nandPhysFile;
            this.nandLogicalFile = nandLogicalFile;
            this.manifestFile = manifestFile;
            this.hello = hello;
            this.bootVerify = bootVerify;
            this.nandInfo = nandInfo;
            this.norDigest = norDigest;
            this.nandPhysDigest = nandPhysDigest;
            this.nandLogicalDigest = nandLogicalDigest;
            this.manifestJson = manifestJson;
        }
    }

    public static final class FlashEgResult {
        public final String modelName;
        public final int unitsWritten;
        public final int payloadBytes;
        public final String egSha256Hex;
        public final int bootCrcBefore;
        public final int bootCrcAfter;
        public final int tailCrcBefore;
        public final int tailCrcAfter;
        public final boolean readbackVerified;

        public FlashEgResult(
                String modelName, int unitsWritten, int payloadBytes, String egSha256Hex,
                int bootCrcBefore, int bootCrcAfter, int tailCrcBefore, int tailCrcAfter,
                boolean readbackVerified) {
            this.modelName = modelName;
            this.unitsWritten = unitsWritten;
            this.payloadBytes = payloadBytes;
            this.egSha256Hex = egSha256Hex;
            this.bootCrcBefore = bootCrcBefore;
            this.bootCrcAfter = bootCrcAfter;
            this.tailCrcBefore = tailCrcBefore;
            this.tailCrcAfter = tailCrcAfter;
            this.readbackVerified = readbackVerified;
        }
    }

    private synchronized byte[] transact(int opcode, byte[] reqPayload, int timeoutMs) throws IOException {
        int seq = nextSeq++;
        NknsFrame req = new NknsFrame(0, opcode, seq, reqPayload);
        byte[] encoded = req.encode();
        transport.write(encoded, 0, encoded.length, timeoutMs);

        NknsFrame resp = NknsFrame.readFrame(transport, timeoutMs);
        if (!resp.isResponse()) {
            throw new NknsFrame.FrameFormatException("Expected RESP flag in NKNS response");
        }
        if (resp.opcode != (opcode & 0xFFFF)) {
            throw new NknsFrame.FrameFormatException(String.format(
                    Locale.US, "Opcode mismatch: sent 0x%04X, got 0x%04X", opcode, resp.opcode));
        }
        if (resp.seq != seq) {
            throw new NknsFrame.FrameFormatException(
                    "Sequence mismatch: sent " + seq + ", got " + resp.seq);
        }
        if (resp.isError()) {
            throw parseErrorPayload(resp.payload);
        }
        return resp.payload;
    }

    private static NknsException parseErrorPayload(byte[] payload) {
        if (payload == null || payload.length < 4) {
            return new NknsException(NknsFrame.STATUS_IO_ERROR, "Malformed empty NKNS error payload");
        }
        int code = NknsFrame.getU32LE(payload, 0);
        if (code == NknsFrame.STATUS_FAULT_TRAPPED && payload.length == 28 && !looksPrintableAscii(payload, 4, 24)) {
            long esr = NknsFrame.getU64LE(payload, 4);
            long far = NknsFrame.getU64LE(payload, 12);
            long elr = NknsFrame.getU64LE(payload, 20);
            String msg = String.format(
                    Locale.US, "esr=%s far=%s elr=%s",
                    NknsFrame.hexU64(esr), NknsFrame.hexU64(far), NknsFrame.hexU64(elr));
            return new NknsException(code, msg, true, esr, far, elr);
        }
        String detail = payload.length > 4
                ? new String(payload, 4, payload.length - 4, StandardCharsets.UTF_8).trim()
                : "";
        return new NknsException(code, detail);
    }

    private static boolean looksPrintableAscii(byte[] data, int off, int len) {
        for (int i = off; i < off + len; i++) {
            int b = data[i] & 0xFF;
            if (b < 0x20 || b > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static void requireLen(String opName, byte[] payload, int expected) throws IOException {
        if (payload.length < expected) {
            throw new NknsFrame.FrameFormatException(
                    opName + " response too short: " + payload.length + " < " + expected);
        }
    }

    private static String readFixedAscii(byte[] buf, int off, int maxLen) {
        int end = off;
        int limit = Math.min(buf.length, off + maxLen);
        while (end < limit && buf[end] != 0) {
            end++;
        }
        return new String(buf, off, end - off, StandardCharsets.UTF_8).trim();
    }

    // ---- Low-level NKNS v1 RPCs ----

    public HelloInfo hello() throws IOException {
        byte[] p = transact(NknsFrame.OP_HELLO, new byte[0], DEFAULT_TIMEOUT_MS);
        requireLen("HELLO", p, 64);
        int modelDisc = p[0] & 0xFF;
        int qualLevel = p[1] & 0xFF;
        int capsLo = NknsFrame.getU16LE(p, 2);
        int capsHi = NknsFrame.getU32LE(p, 4);
        long norSize = NknsFrame.getU32UnsignedLE(p, 8);
        int norUnit = NknsFrame.getU32LE(p, 12);
        int norBootEnd = NknsFrame.getU32LE(p, 16);
        int norEgEnd = NknsFrame.getU32LE(p, 20);
        int nandBlocks = NknsFrame.getU32LE(p, 24);
        int nandPpb = NknsFrame.getU32LE(p, 28);
        String buildTag = readFixedAscii(p, 32, 32);
        return new HelloInfo(
                modelDisc, qualLevel, capsLo, capsHi,
                norSize, norUnit, norBootEnd, norEgEnd,
                nandBlocks, nandPpb, buildTag);
    }

    public StatusInfo status() throws IOException {
        byte[] p = transact(NknsFrame.OP_STATUS, new byte[0], DEFAULT_TIMEOUT_MS);
        requireLen("STATUS", p, 24);
        return new StatusInfo(
                NknsFrame.getU32LE(p, 0),
                NknsFrame.getU32LE(p, 4),
                NknsFrame.getU32LE(p, 8),
                NknsFrame.getU32LE(p, 12),
                NknsFrame.getU32LE(p, 16) != 0,
                NknsFrame.getU32LE(p, 20) != 0);
    }

    public byte[] norRead(int off, int len) throws IOException {
        if (len <= 0 || len > NOR_READ_FAST_CHUNK) {
            throw new IllegalArgumentException("NOR_READ len must be 1..65536: " + len);
        }
        byte[] req = new byte[8];
        NknsFrame.putU32LE(req, 0, off);
        NknsFrame.putU32LE(req, 4, len);
        byte[] resp = transact(NknsFrame.OP_NOR_READ, req, DEFAULT_TIMEOUT_MS);
        if (resp.length != len) {
            throw new NknsFrame.FrameFormatException(
                    "NOR_READ size mismatch: requested " + len + ", got " + resp.length);
        }
        return resp;
    }

    public int norCrc32(int off, int len) throws IOException {
        byte[] req = new byte[8];
        NknsFrame.putU32LE(req, 0, off);
        NknsFrame.putU32LE(req, 4, len);
        byte[] resp = transact(NknsFrame.OP_NOR_CRC32, req, HASH_TIMEOUT_MS);
        requireLen("NOR_CRC32", resp, 4);
        return NknsFrame.getU32LE(resp, 0);
    }

    public HashInfo norHash(int off, int len) throws IOException {
        byte[] req = new byte[8];
        NknsFrame.putU32LE(req, 0, off);
        NknsFrame.putU32LE(req, 4, len);
        byte[] resp = transact(NknsFrame.OP_NOR_HASH, req, HASH_TIMEOUT_MS);
        requireLen("NOR_HASH", resp, 36);
        int crc32 = NknsFrame.getU32LE(resp, 0);
        byte[] sha256 = Arrays.copyOfRange(resp, 4, 36);
        return new HashInfo(crc32, sha256);
    }

    public EraseResult norEraseUnit(int unitIdx, int liveUnitCrc32, int flags) throws IOException {
        byte[] req = new byte[12];
        NknsFrame.putU32LE(req, 0, unitIdx);
        NknsFrame.putU32LE(req, 4, liveUnitCrc32);
        NknsFrame.putU32LE(req, 8, flags);
        byte[] resp = transact(NknsFrame.OP_NOR_ERASE_UNIT, req, ERASE_TIMEOUT_MS);
        requireLen("NOR_ERASE_UNIT", resp, 8);
        return new EraseResult(NknsFrame.getU32LE(resp, 0), NknsFrame.getU32LE(resp, 4) != 0);
    }

    public ProgramResult norProgramPage(int off, byte[] data, int flags) throws IOException {
        if (data == null || data.length == 0 || data.length > NOR_PROGRAM_CHUNK) {
            throw new IllegalArgumentException("NOR_PROGRAM_PAGE len must be 1..256");
        }
        if ((off & 3) != 0 || (data.length & 3) != 0) {
            throw new IllegalArgumentException("NOR_PROGRAM_PAGE offset and len must be 4-byte aligned");
        }
        if (((off & 0xFF) + data.length) > NOR_PROGRAM_CHUNK) {
            throw new IllegalArgumentException("NOR_PROGRAM_PAGE must not cross 256-byte page boundary");
        }
        byte[] req = new byte[8 + data.length];
        NknsFrame.putU32LE(req, 0, off);
        NknsFrame.putU32LE(req, 4, flags);
        System.arraycopy(data, 0, req, 8, data.length);
        byte[] resp = transact(NknsFrame.OP_NOR_PROGRAM_PAGE, req, DEFAULT_TIMEOUT_MS);
        requireLen("NOR_PROGRAM_PAGE", resp, 12);
        return new ProgramResult(
                NknsFrame.getU32LE(resp, 0),
                NknsFrame.getU32LE(resp, 4),
                NknsFrame.getU32LE(resp, 8));
    }

    public BootVerifyInfo norVerifyBoot() throws IOException {
        byte[] resp = transact(NknsFrame.OP_NOR_VERIFY_BOOT, new byte[0], HASH_TIMEOUT_MS);
        requireLen("NOR_VERIFY_BOOT", resp, 40);
        int bootCrc = NknsFrame.getU32LE(resp, 0);
        byte[] bootSha = Arrays.copyOfRange(resp, 4, 36);
        int tailCrc = NknsFrame.getU32LE(resp, 36);
        return new BootVerifyInfo(bootCrc, bootSha, tailCrc);
    }

    public NandInfo nandInfo() throws IOException {
        byte[] resp = transact(NknsFrame.OP_NAND_INFO, new byte[0], DEFAULT_TIMEOUT_MS);
        requireLen("NAND_INFO", resp, 28);
        boolean mounted = NknsFrame.getU32LE(resp, 0) != 0;
        int totalBlocks = NknsFrame.getU32LE(resp, 4);
        int logicalPages = NknsFrame.getU32LE(resp, 8);
        int mappedPages = NknsFrame.getU32LE(resp, 12);
        long sbSeq = NknsFrame.getU64LE(resp, 16);
        String magic = readFixedAscii(resp, 24, 4);
        return new NandInfo(mounted, totalBlocks, logicalPages, mappedPages, sbSeq, magic);
    }

    public byte[] nandReadPhys(int physPage) throws IOException {
        byte[] req = new byte[4];
        NknsFrame.putU32LE(req, 0, physPage);
        byte[] resp = transact(NknsFrame.OP_NAND_READ_PHYS, req, DEFAULT_TIMEOUT_MS);
        if (resp.length != ModelSpec.NAND_PAGE_PHYS) {
            throw new NknsFrame.FrameFormatException(
                    "NAND_READ_PHYS size mismatch: expected 2112, got " + resp.length);
        }
        return resp;
    }

    public byte[] nandReadLogical(int lpn) throws IOException {
        byte[] req = new byte[4];
        NknsFrame.putU32LE(req, 0, lpn);
        byte[] resp = transact(NknsFrame.OP_NAND_READ_LOGICAL, req, DEFAULT_TIMEOUT_MS);
        if (resp.length != ModelSpec.NAND_PAGE_MAIN) {
            throw new NknsFrame.FrameFormatException(
                    "NAND_READ_LOGICAL size mismatch: expected 2048, got " + resp.length);
        }
        return resp;
    }

    public byte[] nandReadPhysMulti(int startPage, int count) throws IOException {
        if (count <= 0 || count > NAND_PHYS_MULTI_MAX) {
            throw new IllegalArgumentException("NAND_READ_PHYS_MULTI count out of range: " + count);
        }
        byte[] req = new byte[8];
        NknsFrame.putU32LE(req, 0, startPage);
        NknsFrame.putU32LE(req, 4, count);
        byte[] resp = transact(NknsFrame.OP_NAND_READ_PHYS_MULTI, req, DEFAULT_TIMEOUT_MS);
        int want = count * ModelSpec.NAND_PAGE_PHYS;
        if (resp.length != want) {
            throw new NknsFrame.FrameFormatException(
                    "NAND_READ_PHYS_MULTI size mismatch: expected " + want + ", got " + resp.length);
        }
        return resp;
    }

    public byte[] nandReadLogicalMulti(int startLpn, int count) throws IOException {
        if (count <= 0 || count > NAND_LOGICAL_MULTI_MAX) {
            throw new IllegalArgumentException("NAND_READ_LOGICAL_MULTI count out of range: " + count);
        }
        byte[] req = new byte[8];
        NknsFrame.putU32LE(req, 0, startLpn);
        NknsFrame.putU32LE(req, 4, count);
        byte[] resp = transact(NknsFrame.OP_NAND_READ_LOGICAL_MULTI, req, DEFAULT_TIMEOUT_MS);
        int want = count * ModelSpec.NAND_PAGE_MAIN;
        if (resp.length != want) {
            throw new NknsFrame.FrameFormatException(
                    "NAND_READ_LOGICAL_MULTI size mismatch: expected " + want + ", got " + resp.length);
        }
        return resp;
    }

    public byte[] memRead(long addr, int len) throws IOException {
        if ((addr & 3L) != 0 || len < 4 || len > 1024 || (len & 3) != 0) {
            throw new IllegalArgumentException("MEM_READ requires 4B-aligned addr and len in 4..1024");
        }
        byte[] req = new byte[12];
        NknsFrame.putU64LE(req, 0, addr);
        NknsFrame.putU32LE(req, 8, len);
        byte[] resp = transact(NknsFrame.OP_MEM_READ, req, DEFAULT_TIMEOUT_MS);
        if (resp.length != len) {
            throw new NknsFrame.FrameFormatException(
                    "MEM_READ size mismatch: requested " + len + ", got " + resp.length);
        }
        return resp;
    }

    public CardInfo cardInfo() throws IOException {
        byte[] resp = transact(NknsFrame.OP_CARD_INFO, new byte[0], DEFAULT_TIMEOUT_MS);
        requireLen("CARD_INFO", resp, 13);
        return new CardInfo(
                NknsFrame.getU32LE(resp, 0) != 0,
                NknsFrame.getU32UnsignedLE(resp, 4),
                NknsFrame.getU32UnsignedLE(resp, 8),
                resp[12] & 0xFF);
    }

    public CardRecoveryResult cardRunRecovery() throws IOException {
        byte[] resp = transact(NknsFrame.OP_CARD_RUN_RECOVERY, new byte[0], HASH_TIMEOUT_MS);
        requireLen("CARD_RUN_RECOVERY", resp, 48);
        return new CardRecoveryResult(
                NknsFrame.getU32LE(resp, 0),
                NknsFrame.getU32LE(resp, 4),
                NknsFrame.getU32LE(resp, 8),
                NknsFrame.getU32LE(resp, 12),
                Arrays.copyOfRange(resp, 16, 48));
    }

    public CardBackupResult cardBackup(int scopeMask, int maxNorBytes, int maxNandPages) throws IOException {
        byte[] req = new byte[12];
        NknsFrame.putU32LE(req, 0, scopeMask);
        NknsFrame.putU32LE(req, 4, maxNorBytes);
        NknsFrame.putU32LE(req, 8, maxNandPages);
        byte[] resp = transact(NknsFrame.OP_CARD_BACKUP, req, CARD_BACKUP_TIMEOUT_MS);
        requireLen("CARD_BACKUP", resp, 40);
        return new CardBackupResult(
                NknsFrame.getU32LE(resp, 0),
                NknsFrame.getU32LE(resp, 4),
                NknsFrame.getU32UnsignedLE(resp, 8),
                NknsFrame.getU32LE(resp, 12),
                NknsFrame.getU32LE(resp, 16),
                NknsFrame.getU32LE(resp, 20),
                NknsFrame.getU32LE(resp, 24),
                NknsFrame.getU32LE(resp, 28),
                NknsFrame.getU32LE(resp, 32),
                NknsFrame.getU32LE(resp, 36));
    }

    // ---- High-level streaming backup & recovery ----

    private static void checkCancelled(AtomicBoolean cancel, String phase) throws CancelledException {
        if (cancel != null && cancel.get()) {
            throw new CancelledException("Cancelled (" + phase + ")");
        }
    }

    private static void notifyProgress(ProgressListener cb, String phase, long done, long total, String detail) {
        if (cb != null) {
            cb.onProgress(phase, done, total, detail);
        }
    }

    public StreamDigest backupNor(OutputStream out, long maxBytes, ProgressListener cb) throws IOException {
        return backupNor(out, maxBytes, cb, null);
    }

    public StreamDigest backupNor(OutputStream out, long maxBytes, ProgressListener cb, AtomicBoolean cancel)
            throws IOException {
        HelloInfo info = hello();
        long total = (maxBytes > 0 && maxBytes < info.norSize) ? maxBytes : info.norSize;
        if (total <= 0 || total > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Invalid NOR backup length: " + total);
        }

        boolean fastBulk = (info.capsLo & NknsFrame.CAP_FAST_BULK) != 0;
        int maxChunk = fastBulk ? NOR_READ_FAST_CHUNK : NOR_READ_CHUNK;

        CRC32 crc = new CRC32();
        MessageDigest sha = NknsFrame.newSha256();
        long done = 0;
        long lastNotify = 0;

        notifyProgress(cb, "NOR Backup", 0, total, "Reading NOR");
        while (done < total) {
            checkCancelled(cancel, "NOR Backup");
            int chunkLen = (int) Math.min(maxChunk, total - done);
            byte[] chunk = norRead((int) done, chunkLen);
            out.write(chunk);
            crc.update(chunk);
            sha.update(chunk);
            done += chunkLen;
            if (done == total || (done - lastNotify) >= 262144) {
                lastNotify = done;
                notifyProgress(cb, "NOR Backup", done, total,
                        String.format(Locale.US, "0x%07X / 0x%07X", done, total));
            }
        }
        out.flush();

        checkCancelled(cancel, "NOR Verify");
        int localCrc = (int) crc.getValue();
        String localShaHex = NknsFrame.toHex(sha.digest());

        if (fastBulk && total > 2L * 1024L * 1024L) {
            notifyProgress(cb, "NOR Verify", total, total, "Checking device NOR_CRC32");
            int devCrc = norCrc32(0, (int) total);
            if (devCrc != localCrc) {
                throw new IOException(String.format(
                        Locale.US,
                        "NOR CRC-32 mismatch: local %s != device %s",
                        NknsFrame.hexU32(localCrc), NknsFrame.hexU32(devCrc)));
            }
            return new StreamDigest(total, localCrc, localShaHex, true);
        }

        notifyProgress(cb, "NOR Verify", total, total, "Checking device NOR_HASH");
        HashInfo devHash = norHash(0, (int) total);

        if (devHash.crc32 != localCrc || !devHash.sha256Hex.equals(localShaHex)) {
            throw new IOException(String.format(
                    Locale.US,
                    "NOR hash mismatch: local CRC=%s SHA=%s != device CRC=%s SHA=%s",
                    NknsFrame.hexU32(localCrc), localShaHex,
                    NknsFrame.hexU32(devHash.crc32), devHash.sha256Hex));
        }
        return new StreamDigest(total, localCrc, localShaHex, true);
    }

    public StreamDigest backupNandPhys(OutputStream out, int startPage, int count, ProgressListener cb)
            throws IOException {
        return backupNandPhys(out, startPage, count, cb, null);
    }

    public StreamDigest backupNandPhys(OutputStream out, int startPage, int count,
                                       ProgressListener cb, AtomicBoolean cancel) throws IOException {
        HelloInfo info = hello();
        int blocks = info.nandBlocks;
        try {
            NandInfo ni = nandInfo();
            if (ni.totalBlocks > 0) {
                blocks = ni.totalBlocks;
            }
        } catch (IOException ignored) {
        }
        int maxPages = blocks * info.nandPpb;
        if (startPage < 0 || startPage >= maxPages) {
            throw new IllegalArgumentException("Invalid startPage: " + startPage);
        }
        int pages = (count > 0) ? Math.min(count, maxPages - startPage) : (maxPages - startPage);
        long totalBytes = (long) pages * ModelSpec.NAND_PAGE_PHYS;

        CRC32 crc = new CRC32();
        MessageDigest sha = NknsFrame.newSha256();
        long doneBytes = 0;

        boolean fastBulk = (info.capsLo & NknsFrame.CAP_FAST_BULK) != 0;
        notifyProgress(cb, "Phys NAND", 0, totalBytes, "Pages " + startPage + ".." + (startPage + pages - 1));
        int i = 0;
        while (i < pages) {
            checkCancelled(cancel, "Phys NAND");
            byte[] chunk;
            int step;
            if (fastBulk && (pages - i) > 1) {
                step = Math.min(NAND_PHYS_MULTI_MAX, pages - i);
                chunk = nandReadPhysMulti(startPage + i, step);
            } else {
                step = 1;
                chunk = nandReadPhys(startPage + i);
            }
            out.write(chunk);
            crc.update(chunk);
            sha.update(chunk);
            doneBytes += chunk.length;
            i += step;
            if (i == pages || (i % 60) < step) {
                notifyProgress(cb, "Phys NAND", doneBytes, totalBytes,
                        String.format(Locale.US, "Page %d / %d (2112 B)", i, pages));
            }
        }
        out.flush();
        return new StreamDigest(doneBytes, (int) crc.getValue(), NknsFrame.toHex(sha.digest()), false);
    }

    public StreamDigest backupNandLogical(OutputStream out, int startLPN, int count, ProgressListener cb)
            throws IOException {
        return backupNandLogical(out, startLPN, count, cb, null);
    }

    public StreamDigest backupNandLogical(OutputStream out, int startLPN, int count,
                                          ProgressListener cb, AtomicBoolean cancel) throws IOException {
        HelloInfo hinfo = hello();
        boolean fastBulk = (hinfo.capsLo & NknsFrame.CAP_FAST_BULK) != 0;
        NandInfo ninfo = nandInfo();
        if (!ninfo.mounted || ninfo.logicalPages <= 0) {
            throw new IOException("ANAND logical volume not mounted");
        }
        if (startLPN < 0 || startLPN >= ninfo.logicalPages) {
            throw new IllegalArgumentException("Invalid startLPN: " + startLPN);
        }
        int pages = (count > 0) ? Math.min(count, ninfo.logicalPages - startLPN) : (ninfo.logicalPages - startLPN);
        long totalBytes = (long) pages * ModelSpec.NAND_PAGE_MAIN;

        CRC32 crc = new CRC32();
        MessageDigest sha = NknsFrame.newSha256();
        long doneBytes = 0;

        notifyProgress(cb, "Logical NAND", 0, totalBytes, "LPN " + startLPN + ".." + (startLPN + pages - 1));
        int i = 0;
        while (i < pages) {
            checkCancelled(cancel, "Logical NAND");
            byte[] chunk;
            int step;
            if (fastBulk && (pages - i) > 1) {
                step = Math.min(NAND_LOGICAL_MULTI_MAX, pages - i);
                chunk = nandReadLogicalMulti(startLPN + i, step);
            } else {
                step = 1;
                chunk = nandReadLogical(startLPN + i);
            }
            out.write(chunk);
            crc.update(chunk);
            sha.update(chunk);
            doneBytes += chunk.length;
            i += step;
            if (i == pages || (i % 64) < step) {
                notifyProgress(cb, "Logical NAND", doneBytes, totalBytes,
                        String.format(Locale.US, "LPN %d / %d (2048 B)", i, pages));
            }
        }
        out.flush();
        return new StreamDigest(doneBytes, (int) crc.getValue(), NknsFrame.toHex(sha.digest()), false);
    }

    public BackupAllResult backupAll(
            File outDir, long norBytesLimit, int nandPhysPagesLimit, int nandLogPagesLimit,
            ProgressListener cb) throws IOException {
        return backupAll(outDir, norBytesLimit, nandPhysPagesLimit, nandLogPagesLimit, cb, null);
    }

    public BackupAllResult backupAll(
            File outDir, long norBytesLimit, int nandPhysPagesLimit, int nandLogPagesLimit,
            ProgressListener cb, AtomicBoolean cancel) throws IOException {
        if (outDir == null) {
            throw new IllegalArgumentException("outDir must not be null");
        }
        if (!outDir.exists() && !outDir.mkdirs()) {
            throw new IOException("Failed to create backup dir: " + outDir.getAbsolutePath());
        }

        HelloInfo hello = hello();
        BootVerifyInfo boot = norVerifyBoot();
        NandInfo ninfo = nandInfo();

        File norTmp = new File(outDir, "nor_full.bin.tmp");
        File physTmp = new File(outDir, "nand_phys.bin.tmp");
        File logTmp = new File(outDir, "nand_logical.bin.tmp");
        File manifestTmp = new File(outDir, "backup_manifest.json.tmp");

        File norFinal = new File(outDir, "nor_full.bin");
        File physFinal = new File(outDir, "nand_phys.bin");
        File logFinal = new File(outDir, "nand_logical.bin");
        File manifestFinal = new File(outDir, "backup_manifest.json");

        try {
            StreamDigest norDigest;
            try (OutputStream os = new BufferedOutputStream(new FileOutputStream(norTmp), 65536)) {
                norDigest = backupNor(os, norBytesLimit, cb, cancel);
            }

            StreamDigest physDigest;
            try (OutputStream os = new BufferedOutputStream(new FileOutputStream(physTmp), 65536)) {
                physDigest = backupNandPhys(os, 0, nandPhysPagesLimit, cb, cancel);
            }

            StreamDigest logDigest;
            try (OutputStream os = new BufferedOutputStream(new FileOutputStream(logTmp), 65536)) {
                logDigest = backupNandLogical(os, 0, nandLogPagesLimit, cb, cancel);
            }

            String manifestJson = buildBackupManifestJson(hello, boot, ninfo, norDigest, physDigest, logDigest);
            try (FileOutputStream fos = new FileOutputStream(manifestTmp)) {
                fos.write(manifestJson.getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }

            atomicReplace(norTmp, norFinal);
            atomicReplace(physTmp, physFinal);
            atomicReplace(logTmp, logFinal);
            atomicReplace(manifestTmp, manifestFinal);

            return new BackupAllResult(
                    outDir, norFinal, physFinal, logFinal, manifestFinal,
                    hello, boot, ninfo, norDigest, physDigest, logDigest, manifestJson);
        } catch (IOException | RuntimeException e) {
            safeDelete(norTmp);
            safeDelete(physTmp);
            safeDelete(logTmp);
            safeDelete(manifestTmp);
            throw e;
        }
    }

    private static void atomicReplace(File tmp, File target) throws IOException {
        if (target.exists() && !target.delete()) {
            throw new IOException("Failed to replace existing file: " + target.getAbsolutePath());
        }
        if (!tmp.renameTo(target)) {
            throw new IOException("Atomic rename failed: " + tmp.getName() + " -> " + target.getName());
        }
    }

    private static void safeDelete(File f) {
        if (f != null && f.exists()) {
            // Best-effort cleanup of temp artifact on failure/cancel.
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    private String buildBackupManifestJson(
            HelloInfo hello, BootVerifyInfo boot, NandInfo ninfo,
            StreamDigest norDigest, StreamDigest physDigest, StreamDigest logDigest) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        String nowUtc = fmt.format(new Date());

        StringBuilder sb = new StringBuilder(1024);
        sb.append("{\n");
        sb.append("  \"schema\": \"nknopen-backup-v1\",\n");
        sb.append("  \"created_utc\": \"").append(jsonEscape(nowUtc)).append("\",\n");
        sb.append("  \"model\": \"").append(jsonEscape(hello.modelName)).append("\",\n");
        sb.append("  \"model_disc\": ").append(hello.modelDisc).append(",\n");
        sb.append("  \"qual_level\": ").append(hello.qualLevel).append(",\n");
        sb.append("  \"qual_label\": \"").append(jsonEscape(hello.qualLabel)).append("\",\n");
        sb.append("  \"build_tag\": \"").append(jsonEscape(hello.buildTag)).append("\",\n");
        sb.append("  \"transport\": \"").append(jsonEscape(transport.describe())).append("\",\n");
        sb.append("  \"boot_crc32\": \"").append(NknsFrame.hexU32(boot.bootCrc32)).append("\",\n");
        sb.append("  \"boot_sha256\": \"").append(boot.bootSha256Hex).append("\",\n");
        sb.append("  \"tail_crc32\": \"").append(NknsFrame.hexU32(boot.tailCrc32)).append("\",\n");
        sb.append("  \"nand_sb_seq\": ").append(ninfo.sbSeq).append(",\n");
        sb.append("  \"nand_nisi_magic\": \"").append(jsonEscape(ninfo.nisiMagic)).append("\",\n");
        sb.append("  \"files\": {\n");
        appendFileDigestJson(sb, "nor_full.bin", norDigest, true);
        sb.append(",\n");
        appendFileDigestJson(sb, "nand_phys.bin", physDigest, false);
        sb.append(",\n");
        appendFileDigestJson(sb, "nand_logical.bin", logDigest, false);
        sb.append("\n  }\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static void appendFileDigestJson(StringBuilder sb, String name, StreamDigest d, boolean includeDevCheck) {
        sb.append("    \"").append(name).append("\": {\n");
        sb.append("      \"size\": ").append(d.bytes).append(",\n");
        sb.append("      \"crc32\": \"").append(NknsFrame.hexU32(d.crc32)).append("\",\n");
        sb.append("      \"sha256\": \"").append(d.sha256Hex).append("\"");
        if (includeDevCheck) {
            sb.append(",\n      \"device_hash_verified\": ").append(d.deviceHashVerified);
        }
        sb.append("\n    }");
    }

    private static String jsonEscape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"':  sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    public FlashEgResult flashEg(String modelName, byte[] egRaw, ProgressListener cb) throws IOException {
        return flashEg(modelName, egRaw, cb, null);
    }

    public FlashEgResult flashEg(String modelName, byte[] egRaw, ProgressListener cb, AtomicBoolean cancel)
            throws IOException {
        ModelSpec spec = ModelSpec.byName(modelName);
        if (spec == null) {
            throw new IllegalArgumentException("Unsupported model: " + modelName);
        }
        ModelSpec.ImageValidationResult validated = ModelSpec.validateEG(spec, egRaw);

        HelloInfo info = hello();
        if (info.modelDisc != spec.disc) {
            throw new IOException(String.format(
                    Locale.US,
                    "Connected body (%s, 0x%02X) does not match target (%s, 0x%02X); write refused",
                    info.modelName, info.modelDisc, spec.name, spec.disc));
        }
        if (info.norUnit != spec.norUnitSize || info.norBootEnd != spec.norBootEnd() || info.norEgEnd != spec.norEgEnd()) {
            throw new IOException("Device NOR geometry mismatches model spec; write refused");
        }

        notifyProgress(cb, "Pre-Verify", 0, validated.payloadLength, "Baseline BootFW + Tail CRC-32");
        BootVerifyInfo before = norVerifyBoot();

        byte[] payload = validated.payload;
        int unitSize = spec.norUnitSize;
        int unitCount = (payload.length + unitSize - 1) / unitSize;
        if (spec.egStartUnit + unitCount - 1 > spec.egEndUnit) {
            throw new IOException("EG unit count overflows into protected calibration tail");
        }

        long writtenBytes = 0;
        for (int u = 0; u < unitCount; u++) {
            checkCancelled(cancel, "Flash EG unit " + (spec.egStartUnit + u));
            int unitIdx = spec.egStartUnit + u;
            int unitOff = unitIdx * unitSize;
            int payloadStart = u * unitSize;
            int payloadRem = Math.min(unitSize, payload.length - payloadStart);

            // Safety double-check: never touch boot or tail units.
            if (!spec.isEgUnit(unitIdx)) {
                throw new IOException("Protection guard: unit " + unitIdx + " is outside writable EG window");
            }

            notifyProgress(cb, "Flash EG", writtenBytes, payload.length,
                    String.format(Locale.US, "Unit %d (%d/%d): erase", unitIdx, u + 1, unitCount));
            HashInfo liveUnit = norHash(unitOff, unitSize);
            EraseResult er = norEraseUnit(unitIdx, liveUnit.crc32, 0);
            if (!er.erasedOk) {
                throw new IOException("NOR unit erase unconfirmed: unit=" + unitIdx);
            }

            int rel = 0;
            while (rel < payloadRem) {
                checkCancelled(cancel, "Program EG unit " + unitIdx);
                int chunk = Math.min(NOR_PROGRAM_CHUNK, payloadRem - rel);
                int alignedLen = (chunk + 3) & ~3;
                byte[] pageBuf = new byte[alignedLen];
                Arrays.fill(pageBuf, (byte) 0xFF);
                System.arraycopy(payload, payloadStart + rel, pageBuf, 0, chunk);

                ProgramResult pr = norProgramPage(unitOff + rel, pageBuf, 0);
                int expectedCrc = NknsFrame.crc32(pageBuf, 0, alignedLen);
                if (pr.writtenLen != alignedLen || pr.readbackCrc32 != expectedCrc) {
                    throw new IOException(String.format(
                            Locale.US,
                            "Page readback mismatch @0x%07X: expected CRC %s, got %s",
                            unitOff + rel, NknsFrame.hexU32(expectedCrc), NknsFrame.hexU32(pr.readbackCrc32)));
                }
                rel += chunk;
                writtenBytes += chunk;
            }
            notifyProgress(cb, "Flash EG", writtenBytes, payload.length,
                    String.format(Locale.US, "Unit %d (%d/%d) verified", unitIdx, u + 1, unitCount));
        }

        notifyProgress(cb, "Post-Verify", payload.length, payload.length, "Verifying EG SHA-256 & BootFW/Tail");
        HashInfo flashedHash = norHash(spec.norBootEnd(), payload.length);
        if (flashedHash.crc32 != validated.crc32 || !flashedHash.sha256Hex.equals(validated.sha256Hex)) {
            throw new IOException(String.format(
                    Locale.US,
                    "EG readback hash mismatch: expected %s, device %s",
                    validated.sha256Hex, flashedHash.sha256Hex));
        }

        BootVerifyInfo after = norVerifyBoot();
        if (before.bootCrc32 != after.bootCrc32
                || !Arrays.equals(before.bootSha256, after.bootSha256)
                || before.tailCrc32 != after.tailCrc32) {
            throw new IOException(String.format(
                    Locale.US,
                    "CRITICAL: BootFW/Tail CRC changed after flash! boot %s->%s, tail %s->%s",
                    NknsFrame.hexU32(before.bootCrc32), NknsFrame.hexU32(after.bootCrc32),
                    NknsFrame.hexU32(before.tailCrc32), NknsFrame.hexU32(after.tailCrc32)));
        }

        return new FlashEgResult(
                spec.name, unitCount, payload.length, validated.sha256Hex,
                before.bootCrc32, after.bootCrc32, before.tailCrc32, after.tailCrc32, true);
    }
}
