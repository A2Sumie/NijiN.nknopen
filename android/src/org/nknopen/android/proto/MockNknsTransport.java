// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * Deterministic in-process virtual Nikon Z8 speaking exact NKNS v1 binary frames.
 * Uses sparse copy-on-write 64 KiB NOR units so full 128 MiB NOR and 65,536-page
 * ANAND NAND work smoothly inside mobile RAM while enforcing real danger-unit
 * protection, 0xFF erase, AND-only bit programming, and fault-trapped MEM_READ.
 */
public final class MockNknsTransport implements ByteStreamTransport {

    private static final String BUILD_TAG = "nknopen-sim-z8-v1";
    private static final String ANAND_SIG = ".__ANAND_DEVICE_DRIVER_SIG_TJ__.";
    private static final int ROOT_MAP_BLOCK = 12;

    private final ModelSpec model;
    private final Map<Integer, byte[]> modifiedNorUnits = new HashMap<>();
    private final ByteArrayOutputStream rxFrameBuffer = new ByteArrayOutputStream();
    private byte[] txQueue = new byte[0];
    private int txPos = 0;

    private boolean closed = false;
    private int lastErr = NknsFrame.STATUS_OK;
    private int norErases = 0;
    private int norPrograms = 0;
    private int cachedBootCrc32;
    private byte[] cachedBootSha256;
    private int cachedTailCrc32;
    private boolean bootCacheValid = false;
    private boolean tailCacheValid = false;

    public MockNknsTransport() {
        this(ModelSpec.Z8);
    }

    public MockNknsTransport(ModelSpec model) {
        this.model = model != null ? model : ModelSpec.Z8;
    }

    @Override
    public synchronized int read(byte[] buf, int off, int len, int timeoutMs) throws IOException {
        if (closed) {
            return -1;
        }
        int avail = txQueue.length - txPos;
        if (avail <= 0) {
            return 0;
        }
        int n = Math.min(avail, len);
        System.arraycopy(txQueue, txPos, buf, off, n);
        txPos += n;
        if (txPos >= txQueue.length) {
            txQueue = new byte[0];
            txPos = 0;
        }
        return n;
    }

    @Override
    public synchronized void write(byte[] buf, int off, int len, int timeoutMs) throws IOException {
        if (closed) {
            throw new IOException("MockNknsTransport is closed");
        }
        rxFrameBuffer.write(buf, off, len);
        processBufferedFrames();
    }

    @Override
    public synchronized void close() {
        closed = true;
        txQueue = new byte[0];
        txPos = 0;
        rxFrameBuffer.reset();
    }

    @Override
    public String describe() {
        return "SIM:" + model.name + " (offline virtual device)";
    }

    private void processBufferedFrames() {
        byte[] raw = rxFrameBuffer.toByteArray();
        if (raw.length < NknsFrame.HEADER_SIZE + NknsFrame.TRAILER_SIZE) {
            return;
        }
        long payloadLenLong = NknsFrame.getU32UnsignedLE(raw, 12);
        if (payloadLenLong > NknsFrame.MAX_PAYLOAD_LEN) {
            rxFrameBuffer.reset();
            enqueueFrame(makeError(0, 0, NknsFrame.STATUS_BAD_ARG, "payload length overflow"));
            return;
        }
        int totalLen = NknsFrame.HEADER_SIZE + (int) payloadLenLong + NknsFrame.TRAILER_SIZE;
        if (raw.length < totalLen) {
            return;
        }
        byte[] frameBytes = Arrays.copyOf(raw, totalLen);
        rxFrameBuffer.reset();
        if (raw.length > totalLen) {
            rxFrameBuffer.write(raw, totalLen, raw.length - totalLen);
        }

        NknsFrame req;
        try {
            req = NknsFrame.decode(frameBytes);
        } catch (NknsFrame.FrameFormatException e) {
            enqueueFrame(makeError(0, 0, NknsFrame.STATUS_CRC_MISMATCH, e.getMessage()));
            return;
        }

        NknsFrame resp = handleRequest(req);
        enqueueFrame(resp);
    }

    private void enqueueFrame(NknsFrame frame) {
        byte[] encoded = frame.encode();
        int rem = txQueue.length - txPos;
        byte[] next = new byte[rem + encoded.length];
        if (rem > 0) {
            System.arraycopy(txQueue, txPos, next, 0, rem);
        }
        System.arraycopy(encoded, 0, next, rem, encoded.length);
        txQueue = next;
        txPos = 0;
    }

    private NknsFrame makeOk(NknsFrame req, byte[] payload) {
        return new NknsFrame(NknsFrame.FLAG_RESP, req.opcode, req.seq, payload);
    }

    private NknsFrame makeError(int opcode, int seq, int statusCode, String detail) {
        lastErr = statusCode;
        byte[] msgBytes = detail != null ? detail.getBytes(StandardCharsets.UTF_8) : new byte[0];
        byte[] payload = new byte[4 + msgBytes.length];
        NknsFrame.putU32LE(payload, 0, statusCode);
        System.arraycopy(msgBytes, 0, payload, 4, msgBytes.length);
        return new NknsFrame(NknsFrame.FLAG_RESP | NknsFrame.FLAG_ERR, opcode, seq, payload);
    }

    private NknsFrame makeFaultTrapped(NknsFrame req, long esr, long far, long elr) {
        lastErr = NknsFrame.STATUS_FAULT_TRAPPED;
        byte[] payload = new byte[28];
        NknsFrame.putU32LE(payload, 0, NknsFrame.STATUS_FAULT_TRAPPED);
        NknsFrame.putU64LE(payload, 4, esr);
        NknsFrame.putU64LE(payload, 12, far);
        NknsFrame.putU64LE(payload, 20, elr);
        return new NknsFrame(NknsFrame.FLAG_RESP | NknsFrame.FLAG_ERR, req.opcode, req.seq, payload);
    }

    private NknsFrame handleRequest(NknsFrame req) {
        switch (req.opcode) {
            case NknsFrame.OP_HELLO:             return handleHello(req);
            case NknsFrame.OP_STATUS:            return handleStatus(req);
            case NknsFrame.OP_NOR_READ:          return handleNorRead(req);
            case NknsFrame.OP_NOR_HASH:          return handleNorHash(req);
            case NknsFrame.OP_NOR_ERASE_UNIT:    return handleNorEraseUnit(req);
            case NknsFrame.OP_NOR_PROGRAM_PAGE:  return handleNorProgramPage(req);
            case NknsFrame.OP_NOR_VERIFY_BOOT:   return handleNorVerifyBoot(req);
            case NknsFrame.OP_NAND_INFO:         return handleNandInfo(req);
            case NknsFrame.OP_NAND_READ_PHYS:    return handleNandReadPhys(req);
            case NknsFrame.OP_NAND_READ_LOGICAL: return handleNandReadLogical(req);
            case NknsFrame.OP_MEM_READ:          return handleMemRead(req);
            case NknsFrame.OP_CARD_INFO:         return handleCardInfo(req);
            case NknsFrame.OP_CARD_RUN_RECOVERY: return handleCardRunRecovery(req);
            case NknsFrame.OP_CARD_BACKUP:       return handleCardBackup(req);
            default:
                return makeError(req.opcode, req.seq, NknsFrame.STATUS_UNSUPPORTED,
                        "Unsupported opcode: " + req.opcode);
        }
    }

    private NknsFrame handleHello(NknsFrame req) {
        byte[] p = new byte[64];
        p[0] = (byte) model.disc;
        p[1] = 0; // qual_level = 0 (sim)
        NknsFrame.putU16LE(p, 2, 0x02FF);
        NknsFrame.putU32LE(p, 4, 0x00000001);
        NknsFrame.putU32LE(p, 8, model.norTotalBytes());
        NknsFrame.putU32LE(p, 12, model.norUnitSize);
        NknsFrame.putU32LE(p, 16, model.norBootEnd());
        NknsFrame.putU32LE(p, 20, model.norEgEnd());
        NknsFrame.putU32LE(p, 24, ModelSpec.NAND_TOTAL_BLOCKS);
        NknsFrame.putU32LE(p, 28, ModelSpec.NAND_PAGES_PER_BLOCK);
        byte[] tag = BUILD_TAG.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(tag, 0, p, 32, Math.min(32, tag.length));
        return makeOk(req, p);
    }

    private NknsFrame handleStatus(NknsFrame req) {
        ensureBootCache();
        byte[] p = new byte[24];
        NknsFrame.putU32LE(p, 0, lastErr);
        NknsFrame.putU32LE(p, 4, cachedBootCrc32);
        NknsFrame.putU32LE(p, 8, norErases);
        NknsFrame.putU32LE(p, 12, norPrograms);
        NknsFrame.putU32LE(p, 16, 1); // card_ready
        NknsFrame.putU32LE(p, 20, 1); // nand_ready
        return makeOk(req, p);
    }

    private NknsFrame handleNorRead(NknsFrame req) {
        if (req.payload.length < 8) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NOR_READ requires 8B args");
        }
        long off = NknsFrame.getU32UnsignedLE(req.payload, 0);
        long len = NknsFrame.getU32UnsignedLE(req.payload, 4);
        if (len == 0 || len > 4096 || off + len > model.norTotalBytes()) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NOR_READ out of bounds");
        }
        byte[] out = new byte[(int) len];
        readNorSlice((int) off, out, 0, (int) len);
        return makeOk(req, out);
    }

    private NknsFrame handleNorHash(NknsFrame req) {
        if (req.payload.length < 8) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NOR_HASH requires 8B args");
        }
        long off = NknsFrame.getU32UnsignedLE(req.payload, 0);
        long len = NknsFrame.getU32UnsignedLE(req.payload, 4);
        if (len == 0 || off + len > model.norTotalBytes()) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NOR_HASH out of bounds");
        }
        CRC32 crc = new CRC32();
        MessageDigest sha = NknsFrame.newSha256();
        hashNorRange((int) off, (int) len, crc, sha);
        byte[] resp = new byte[36];
        NknsFrame.putU32LE(resp, 0, (int) crc.getValue());
        System.arraycopy(sha.digest(), 0, resp, 4, 32);
        return makeOk(req, resp);
    }

    private NknsFrame handleNorEraseUnit(NknsFrame req) {
        if (req.payload.length < 12) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NOR_ERASE_UNIT requires 12B args");
        }
        int unitIdx = NknsFrame.getU32LE(req.payload, 0);
        int expectedLiveCrc = NknsFrame.getU32LE(req.payload, 4);
        int flags = NknsFrame.getU32LE(req.payload, 8);

        if (unitIdx < 0 || unitIdx >= model.totalUnits) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "Invalid NOR unit index");
        }
        if (model.isBootUnit(unitIdx)) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_DANGER_BLOCKED,
                    "BootFW unit " + unitIdx + " is permanently write-protected");
        }
        if (model.isTailUnit(unitIdx) && (flags & NknsFrame.NOR_FLAG_ALLOW_TAIL_DANGER) == 0) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_DANGER_BLOCKED,
                    "Calibration tail unit " + unitIdx + " requires ALLOW_TAIL_DANGER");
        }

        byte[] unit = getOrMaterializeUnit(unitIdx);
        int liveCrc = NknsFrame.crc32(unit, 0, unit.length);
        if (liveCrc != expectedLiveCrc) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_CRC_MISMATCH,
                    "live_unit_crc32 mismatch: device=" + NknsFrame.hexU32(liveCrc)
                            + " req=" + NknsFrame.hexU32(expectedLiveCrc));
        }

        Arrays.fill(unit, (byte) 0xFF);
        norErases++;
        if (model.isTailUnit(unitIdx)) {
            tailCacheValid = false;
        }
        byte[] resp = new byte[8];
        NknsFrame.putU32LE(resp, 0, unitIdx);
        NknsFrame.putU32LE(resp, 4, 1);
        return makeOk(req, resp);
    }

    private NknsFrame handleNorProgramPage(NknsFrame req) {
        if (req.payload.length < 12) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NOR_PROGRAM_PAGE payload too short");
        }
        long offLong = NknsFrame.getU32UnsignedLE(req.payload, 0);
        int flags = NknsFrame.getU32LE(req.payload, 4);
        int dataLen = req.payload.length - 8;

        if ((offLong & 3L) != 0 || dataLen == 0 || dataLen > 256 || (dataLen & 3) != 0
                || ((offLong & 0xFFL) + dataLen) > 256 || offLong + dataLen > model.norTotalBytes()) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "Invalid NOR_PROGRAM_PAGE geometry");
        }
        int off = (int) offLong;
        int unitIdx = off / model.norUnitSize;
        int rel = off % model.norUnitSize;

        if (model.isBootUnit(unitIdx)) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_DANGER_BLOCKED,
                    "BootFW unit " + unitIdx + " cannot be programmed");
        }
        if (model.isTailUnit(unitIdx) && (flags & NknsFrame.NOR_FLAG_ALLOW_TAIL_DANGER) == 0) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_DANGER_BLOCKED,
                    "Calibration tail unit " + unitIdx + " requires ALLOW_TAIL_DANGER");
        }

        byte[] unit = getOrMaterializeUnit(unitIdx);
        boolean bitViolation = false;
        for (int i = 0; i < dataLen; i++) {
            int want = req.payload[8 + i] & 0xFF;
            int after = (unit[rel + i] & 0xFF) & want; // Real NOR flash: programming only clears 1 -> 0.
            unit[rel + i] = (byte) after;
            if (after != want) {
                bitViolation = true;
            }
        }
        norPrograms++;
        if (model.isTailUnit(unitIdx)) {
            tailCacheValid = false;
        }
        if (bitViolation) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_VERIFY_FAILED,
                    "NOR readback mismatch (0->1 bit requires unit erase first)");
        }
        int readbackCrc = NknsFrame.crc32(unit, rel, dataLen);
        byte[] resp = new byte[12];
        NknsFrame.putU32LE(resp, 0, off);
        NknsFrame.putU32LE(resp, 4, dataLen);
        NknsFrame.putU32LE(resp, 8, readbackCrc);
        return makeOk(req, resp);
    }

    private NknsFrame handleNorVerifyBoot(NknsFrame req) {
        ensureBootCache();
        ensureTailCache();
        byte[] resp = new byte[40];
        NknsFrame.putU32LE(resp, 0, cachedBootCrc32);
        System.arraycopy(cachedBootSha256, 0, resp, 4, 32);
        NknsFrame.putU32LE(resp, 36, cachedTailCrc32);
        return makeOk(req, resp);
    }

    private NknsFrame handleNandInfo(NknsFrame req) {
        byte[] resp = new byte[28];
        NknsFrame.putU32LE(resp, 0, 1); // mounted
        NknsFrame.putU32LE(resp, 4, ModelSpec.NAND_TOTAL_BLOCKS);
        NknsFrame.putU32LE(resp, 8, ModelSpec.NAND_MAX_LOGICAL_PAGES);
        NknsFrame.putU32LE(resp, 12, ModelSpec.NAND_MAX_LOGICAL_PAGES);
        NknsFrame.putU64LE(resp, 16, 42L); // sb_seq
        resp[24] = 'N';
        resp[25] = 'I';
        resp[26] = 'S';
        resp[27] = 'I';
        return makeOk(req, resp);
    }

    private NknsFrame handleNandReadPhys(NknsFrame req) {
        if (req.payload.length < 4) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NAND_READ_PHYS requires 4B arg");
        }
        int physPage = NknsFrame.getU32LE(req.payload, 0);
        if (physPage < 0 || physPage >= ModelSpec.NAND_TOTAL_PHYS_PAGES) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "phys_page out of range");
        }
        return makeOk(req, synthesizePhysPage(physPage));
    }

    private NknsFrame handleNandReadLogical(NknsFrame req) {
        if (req.payload.length < 4) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "NAND_READ_LOGICAL requires 4B arg");
        }
        int lpn = NknsFrame.getU32LE(req.payload, 0);
        if (lpn < 0 || lpn >= ModelSpec.NAND_MAX_LOGICAL_PAGES) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "lpn out of range");
        }
        return makeOk(req, synthesizeLogicalPage(lpn));
    }

    private NknsFrame handleMemRead(NknsFrame req) {
        if (req.payload.length < 12) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "MEM_READ requires 12B args");
        }
        long addr = NknsFrame.getU64LE(req.payload, 0);
        int len = NknsFrame.getU32LE(req.payload, 8);
        if ((addr & 3L) != 0 || len < 4 || len > 1024 || (len & 3) != 0) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "MEM_READ alignment/len invalid");
        }

        // SNOR XIP DAC window: 0x4000_0000 .. 0x47FF_FFFF
        if (addr >= 0x4000_0000L && addr + len <= 0x4800_0000L) {
            byte[] out = new byte[len];
            readNorSlice((int) (addr - 0x4000_0000L), out, 0, len);
            return makeOk(req, out);
        }
        // Payload RAM window: 0x08_4000_0000 .. 0x08_403F_FFFF
        if (addr >= 0x08_4000_0000L && addr + len <= 0x08_4040_0000L) {
            byte[] out = new byte[len];
            fillDeterministic(out, 0, len, (int) (addr - 0x08_4000_0000L), 0x5A840200);
            return makeOk(req, out);
        }
        // Main DRAM window: 0x0A_0000_0000 .. 0x0A_00FF_FFFF
        if (addr >= 0x0A_0000_0000L && addr + len <= 0x0A_0100_0000L) {
            byte[] out = new byte[len];
            fillDeterministic(out, 0, len, (int) (addr - 0x0A_0000_0000L), 0x0AD00000);
            return makeOk(req, out);
        }
        // Unmapped address: emulate AArch64 EL3 synchronous data abort trap.
        return makeFaultTrapped(req, 0x0000000096000004L, addr, model.loadAddr + 0x1A40L);
    }

    private NknsFrame handleCardInfo(NknsFrame req) {
        byte[] resp = new byte[13];
        NknsFrame.putU32LE(resp, 0, 1);        // ready
        NknsFrame.putU32LE(resp, 4, 2048);     // part_lba
        NknsFrame.putU32LE(resp, 8, 62333952); // ~32 GB card sectors
        resp[12] = 1;                          // FAT32
        return makeOk(req, resp);
    }

    private NknsFrame handleCardRunRecovery(NknsFrame req) {
        ensureBootCache();
        byte[] synthEg = new byte[4096];
        NknsFrame.putU32LE(synthEg, 0, 0x14000040);
        fillDeterministic(synthEg, 4, synthEg.length - 4, 4, 0xE6000001);
        byte[] sha = NknsFrame.sha256(synthEg);
        byte[] resp = new byte[48];
        NknsFrame.putU32LE(resp, 0, NknsFrame.STATUS_OK);
        NknsFrame.putU32LE(resp, 4, 1);
        NknsFrame.putU32LE(resp, 8, cachedBootCrc32);
        NknsFrame.putU32LE(resp, 12, cachedBootCrc32);
        System.arraycopy(sha, 0, resp, 16, 32);
        return makeOk(req, resp);
    }

    private NknsFrame handleCardBackup(NknsFrame req) {
        if (req.payload.length < 12) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "CARD_BACKUP requires 12B args");
        }
        int scopeMask = NknsFrame.getU32LE(req.payload, 0);
        int maxNor = NknsFrame.getU32LE(req.payload, 4);
        int maxNand = NknsFrame.getU32LE(req.payload, 8);
        if ((scopeMask & NknsFrame.CARD_BACKUP_ALL) == 0) {
            return makeError(req.opcode, req.seq, NknsFrame.STATUS_BAD_ARG, "CARD_BACKUP empty scope");
        }
        ensureBootCache();
        ensureTailCache();

        int scopeDone = 0;
        int norBytes = 0;
        int norCrc = 0;
        int physPages = 0;
        int physCrc = 0;
        int logPages = 0;
        int logCrc = 0;

        if ((scopeMask & NknsFrame.CARD_BACKUP_NAND_PHYS) != 0) {
            int count = (maxNand > 0) ? Math.min(maxNand, ModelSpec.NAND_TOTAL_PHYS_PAGES) : 64;
            CRC32 crc = new CRC32();
            for (int p = 0; p < count; p++) {
                crc.update(synthesizePhysPage(p));
            }
            physPages = count;
            physCrc = (int) crc.getValue();
            scopeDone |= NknsFrame.CARD_BACKUP_NAND_PHYS;
        }
        if ((scopeMask & NknsFrame.CARD_BACKUP_NAND_LOGICAL) != 0) {
            int count = (maxNand > 0) ? Math.min(maxNand, ModelSpec.NAND_MAX_LOGICAL_PAGES) : 64;
            CRC32 crc = new CRC32();
            for (int l = 0; l < count; l++) {
                crc.update(synthesizeLogicalPage(l));
            }
            logPages = count;
            logCrc = (int) crc.getValue();
            scopeDone |= NknsFrame.CARD_BACKUP_NAND_LOGICAL;
        }
        if ((scopeMask & NknsFrame.CARD_BACKUP_NOR) != 0) {
            int total = (maxNor > 0) ? Math.min(maxNor, model.norTotalBytes()) : 65536;
            CRC32 crc = new CRC32();
            hashNorRange(0, total, crc, null);
            norBytes = total;
            norCrc = (int) crc.getValue();
            scopeDone |= NknsFrame.CARD_BACKUP_NOR;
        }

        byte[] resp = new byte[40];
        NknsFrame.putU32LE(resp, 0, NknsFrame.STATUS_OK);
        NknsFrame.putU32LE(resp, 4, scopeDone);
        NknsFrame.putU32LE(resp, 8, norBytes);
        NknsFrame.putU32LE(resp, 12, norCrc);
        NknsFrame.putU32LE(resp, 16, physPages);
        NknsFrame.putU32LE(resp, 20, physCrc);
        NknsFrame.putU32LE(resp, 24, logPages);
        NknsFrame.putU32LE(resp, 28, logCrc);
        NknsFrame.putU32LE(resp, 32, cachedBootCrc32);
        NknsFrame.putU32LE(resp, 36, cachedTailCrc32);
        return makeOk(req, resp);
    }

    // ---- Sparse deterministic NOR & NAND synthesis ----

    private byte[] getOrMaterializeUnit(int unitIdx) {
        byte[] existing = modifiedNorUnits.get(unitIdx);
        if (existing != null) {
            return existing;
        }
        byte[] unit = synthesizeNorUnit(unitIdx);
        modifiedNorUnits.put(unitIdx, unit);
        return unit;
    }

    private byte[] synthesizeNorUnit(int unitIdx) {
        int unitSize = model.norUnitSize;
        byte[] unit = new byte[unitSize];
        int baseOff = unitIdx * unitSize;
        int seed;
        if (model.isBootUnit(unitIdx)) {
            seed = 0xB007F000 ^ (unitIdx * 0x9E3779B9);
        } else if (model.isEgUnit(unitIdx)) {
            seed = 0xE6001000 ^ (unitIdx * 0x85EBCA6B);
        } else {
            seed = 0xCA11B000 ^ (unitIdx * 0xC2B2AE35);
        }
        fillDeterministic(unit, 0, unitSize, baseOff, seed);
        if (unitIdx == 0) {
            byte[] tag = ("NKN_SIM_BOOTFW_" + model.name).getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(tag, 0, unit, 0, Math.min(tag.length, 32));
        } else if (unitIdx == model.egStartUnit) {
            // Valid AArch64 unconditional branch B +0x100 at 0x160000.
            NknsFrame.putU32LE(unit, 0, 0x14000040);
        } else if (unitIdx == model.tailStartUnit) {
            byte[] tag = ("NKN_SIM_CALIB_TAIL_" + model.name).getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(tag, 0, unit, 0, Math.min(tag.length, 32));
        }
        return unit;
    }

    private void readNorSlice(int off, byte[] dst, int dstOff, int len) {
        int unitSize = model.norUnitSize;
        int remaining = len;
        int curOff = off;
        int curDst = dstOff;
        while (remaining > 0) {
            int unitIdx = curOff / unitSize;
            int inUnit = curOff % unitSize;
            int chunk = Math.min(remaining, unitSize - inUnit);
            byte[] mod = modifiedNorUnits.get(unitIdx);
            byte[] src = (mod != null) ? mod : synthesizeNorUnit(unitIdx);
            System.arraycopy(src, inUnit, dst, curDst, chunk);
            curOff += chunk;
            curDst += chunk;
            remaining -= chunk;
        }
    }

    private void hashNorRange(int off, int len, CRC32 crc, MessageDigest sha) {
        int unitSize = model.norUnitSize;
        int remaining = len;
        int curOff = off;
        while (remaining > 0) {
            int unitIdx = curOff / unitSize;
            int inUnit = curOff % unitSize;
            int chunk = Math.min(remaining, unitSize - inUnit);
            byte[] mod = modifiedNorUnits.get(unitIdx);
            byte[] src = (mod != null) ? mod : synthesizeNorUnit(unitIdx);
            if (crc != null) {
                crc.update(src, inUnit, chunk);
            }
            if (sha != null) {
                sha.update(src, inUnit, chunk);
            }
            curOff += chunk;
            remaining -= chunk;
        }
    }

    private void ensureBootCache() {
        if (bootCacheValid) {
            return;
        }
        CRC32 crc = new CRC32();
        MessageDigest sha = NknsFrame.newSha256();
        hashNorRange(0, model.norBootEnd(), crc, sha);
        cachedBootCrc32 = (int) crc.getValue();
        cachedBootSha256 = sha.digest();
        bootCacheValid = true;
    }

    private void ensureTailCache() {
        if (tailCacheValid) {
            return;
        }
        CRC32 crc = new CRC32();
        hashNorRange(model.norEgEnd(), model.norTotalBytes() - model.norEgEnd(), crc, null);
        cachedTailCrc32 = (int) crc.getValue();
        tailCacheValid = true;
    }

    private byte[] synthesizePhysPage(int physPage) {
        byte[] page = new byte[ModelSpec.NAND_PAGE_PHYS];
        int block = physPage / ModelSpec.NAND_PAGES_PER_BLOCK;
        int pageInBlock = physPage % ModelSpec.NAND_PAGES_PER_BLOCK;

        // Default OOB clean marker
        Arrays.fill(page, ModelSpec.NAND_PAGE_MAIN, ModelSpec.NAND_PAGE_PHYS, (byte) 0xFF);

        if (block == 0 && pageInBlock == 0) {
            // ANAND Superblock
            byte[] sig = ANAND_SIG.getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(sig, 0, page, 0, Math.min(32, sig.length));
            NknsFrame.putU16LE(page, 0xD0, ROOT_MAP_BLOCK);
            page[ModelSpec.NAND_PAGE_MAIN] = (byte) 0xFF;
            page[ModelSpec.NAND_PAGE_MAIN + 1] = 8; // superblock OOB marker
            return page;
        }

        int rootMapBasePage = ROOT_MAP_BLOCK * ModelSpec.NAND_PAGES_PER_BLOCK;
        if (physPage >= rootMapBasePage + 1 && physPage <= rootMapBasePage + 108) {
            int mapIdx = physPage - (rootMapBasePage + 1);
            int lpnBase = mapIdx * 512;
            int dataBasePhys = (ROOT_MAP_BLOCK + 2) * ModelSpec.NAND_PAGES_PER_BLOCK;
            for (int i = 0; i < 512; i++) {
                int lpn = lpnBase + i;
                int mappedPhys = (lpn < ModelSpec.NAND_MAX_LOGICAL_PAGES) ? (dataBasePhys + lpn) : 0xFFFFFFFF;
                NknsFrame.putU32LE(page, i * 4, mappedPhys);
            }
            page[ModelSpec.NAND_PAGE_MAIN] = (byte) 0xFF;
            page[ModelSpec.NAND_PAGE_MAIN + 1] = 4; // map page OOB marker
            return page;
        }

        int dataBasePhys = (ROOT_MAP_BLOCK + 2) * ModelSpec.NAND_PAGES_PER_BLOCK;
        if (physPage >= dataBasePhys && physPage < dataBasePhys + ModelSpec.NAND_MAX_LOGICAL_PAGES) {
            int lpn = physPage - dataBasePhys;
            byte[] logical = synthesizeLogicalPage(lpn);
            System.arraycopy(logical, 0, page, 0, ModelSpec.NAND_PAGE_MAIN);
            page[ModelSpec.NAND_PAGE_MAIN] = (byte) 0xFF;
            page[ModelSpec.NAND_PAGE_MAIN + 1] = 1;
            NknsFrame.putU32LE(page, ModelSpec.NAND_PAGE_MAIN + 4, lpn);
            return page;
        }

        fillDeterministic(page, 0, ModelSpec.NAND_PAGE_MAIN, physPage * ModelSpec.NAND_PAGE_MAIN,
                0xA1A00000 ^ physPage);
        return page;
    }

    private byte[] synthesizeLogicalPage(int lpn) {
        byte[] page = new byte[ModelSpec.NAND_PAGE_MAIN];
        fillDeterministic(page, 0, page.length, lpn * ModelSpec.NAND_PAGE_MAIN, 0x4E495349 ^ (lpn * 0x9E3779B1));
        if (lpn == 0) {
            page[0] = 'N';
            page[1] = 'I';
            page[2] = 'S';
            page[3] = 'I';
            NknsFrame.putU32LE(page, 4, 0x00010000);
            NknsFrame.putU32LE(page, 8, ModelSpec.NAND_MAX_LOGICAL_PAGES);
        }
        return page;
    }

    private static void fillDeterministic(byte[] dst, int off, int len, int addrBias, int seed) {
        int s = seed ^ (addrBias * 0x45D9F3B);
        if (s == 0) {
            s = 0x13579BDF;
        }
        int i = 0;
        while (i + 4 <= len) {
            s ^= (s << 13);
            s ^= (s >>> 17);
            s ^= (s << 5);
            dst[off + i]     = (byte) (s & 0xFF);
            dst[off + i + 1] = (byte) ((s >>> 8) & 0xFF);
            dst[off + i + 2] = (byte) ((s >>> 16) & 0xFF);
            dst[off + i + 3] = (byte) ((s >>> 24) & 0xFF);
            i += 4;
        }
        while (i < len) {
            s ^= (s << 13);
            s ^= (s >>> 17);
            s ^= (s << 5);
            dst[off + i] = (byte) (s & 0xFF);
            i++;
        }
    }
}
