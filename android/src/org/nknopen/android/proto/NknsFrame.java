// SPDX-License-Identifier: Apache-2.0
package org.nknopen.android.proto;

import java.io.EOFException;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.zip.CRC32;

/**
 * NKNS v1 binary frame encoder/decoder and checksum/hash primitives
 * per docs/SAPP_RECOVERY_SPEC.md section 3.
 */
public final class NknsFrame {

    public static final byte[] MAGIC = new byte[] { 0x4E, 0x4B, 0x4E, 0x53 }; // "NKNS"
    public static final int VERSION = 0x01;
    public static final int HEADER_SIZE = 16;
    public static final int TRAILER_SIZE = 4;
    public static final int MAX_PAYLOAD_LEN = 65536;

    // Frame flags
    public static final int FLAG_RESP = 0x01;
    public static final int FLAG_ERR  = 0x02;
    public static final int FLAG_MORE = 0x04;

    // Opcodes
    public static final int OP_HELLO             = 0x0001;
    public static final int OP_STATUS            = 0x0002;
    public static final int OP_NOR_READ          = 0x0010;
    public static final int OP_NOR_HASH          = 0x0011;
    public static final int OP_NOR_ERASE_UNIT    = 0x0012;
    public static final int OP_NOR_PROGRAM_PAGE  = 0x0013;
    public static final int OP_NOR_VERIFY_BOOT        = 0x0014;
    public static final int OP_NOR_CRC32              = 0x0015;
    public static final int OP_NAND_INFO              = 0x0020;
    public static final int OP_NAND_READ_PHYS         = 0x0021;
    public static final int OP_NAND_READ_LOGICAL      = 0x0022;
    public static final int OP_NAND_READ_PHYS_MULTI   = 0x0023;
    public static final int OP_NAND_READ_LOGICAL_MULTI = 0x0024;
    public static final int CAP_FAST_BULK             = 0x0400;
    public static final int OP_MEM_READ          = 0x0030;
    public static final int OP_CARD_INFO         = 0x0040;
    public static final int OP_CARD_RUN_RECOVERY = 0x0041;
    public static final int OP_CARD_BACKUP       = 0x0042;

    // CARD_BACKUP (0x0042) scope bitmasks
    public static final int CARD_BACKUP_NAND_PHYS    = 0x00000001;
    public static final int CARD_BACKUP_NAND_LOGICAL = 0x00000002;
    public static final int CARD_BACKUP_NOR          = 0x00000004;
    public static final int CARD_BACKUP_NAND         = CARD_BACKUP_NAND_PHYS | CARD_BACKUP_NAND_LOGICAL;
    public static final int CARD_BACKUP_ALL          = CARD_BACKUP_NAND_PHYS | CARD_BACKUP_NAND_LOGICAL | CARD_BACKUP_NOR;

    // Error status codes
    public static final int STATUS_OK              = 0;
    public static final int STATUS_BAD_ARG         = 1;
    public static final int STATUS_UNSUPPORTED     = 2;
    public static final int STATUS_DANGER_BLOCKED  = 3;
    public static final int STATUS_CRC_MISMATCH    = 4;
    public static final int STATUS_IO_ERROR        = 5;
    public static final int STATUS_VERIFY_FAILED   = 6;
    public static final int STATUS_MEDIA_NOT_READY = 7;
    public static final int STATUS_FAULT_TRAPPED   = 8;
    public static final int STATUS_BAD_IMAGE       = 9;

    // Erase/program flags
    public static final int NOR_FLAG_ALLOW_TAIL_DANGER = 0x00000001;

    private static final int MAX_RESYNC_BYTES = 4096;
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    public final int version;
    public final int flags;
    public final int opcode;
    public final int seq;
    public final byte[] payload;

    public NknsFrame(int flags, int opcode, int seq, byte[] payload) {
        this(VERSION, flags, opcode, seq, payload);
    }

    public NknsFrame(int version, int flags, int opcode, int seq, byte[] payload) {
        if (payload == null) {
            payload = new byte[0];
        }
        if (payload.length > MAX_PAYLOAD_LEN) {
            throw new IllegalArgumentException("NKNS payload exceeds 65536 bytes: " + payload.length);
        }
        this.version = version & 0xFF;
        this.flags = flags & 0xFF;
        this.opcode = opcode & 0xFFFF;
        this.seq = seq;
        this.payload = payload;
    }

    public boolean isResponse() {
        return (flags & FLAG_RESP) != 0;
    }

    public boolean isError() {
        return (flags & FLAG_ERR) != 0;
    }

    public boolean hasMore() {
        return (flags & FLAG_MORE) != 0;
    }

    public byte[] encode() {
        int bodyLen = HEADER_SIZE + payload.length;
        byte[] out = new byte[bodyLen + TRAILER_SIZE];
        System.arraycopy(MAGIC, 0, out, 0, 4);
        out[4] = (byte) version;
        out[5] = (byte) flags;
        putU16LE(out, 6, opcode);
        putU32LE(out, 8, seq);
        putU32LE(out, 12, payload.length);
        if (payload.length > 0) {
            System.arraycopy(payload, 0, out, HEADER_SIZE, payload.length);
        }
        int crc = crc32(out, 0, bodyLen);
        putU32LE(out, bodyLen, crc);
        return out;
    }

    public static NknsFrame decode(byte[] raw) throws FrameFormatException {
        if (raw == null || raw.length < HEADER_SIZE + TRAILER_SIZE) {
            throw new FrameFormatException("Frame too short: " + (raw == null ? 0 : raw.length));
        }
        for (int i = 0; i < 4; i++) {
            if (raw[i] != MAGIC[i]) {
                throw new FrameFormatException("Invalid NKNS magic");
            }
        }
        int ver = raw[4] & 0xFF;
        if (ver != VERSION) {
            throw new FrameFormatException("Unsupported NKNS version: " + ver);
        }
        int flags = raw[5] & 0xFF;
        int opcode = getU16LE(raw, 6);
        int seq = getU32LE(raw, 8);
        long payloadLenLong = getU32UnsignedLE(raw, 12);
        if (payloadLenLong > MAX_PAYLOAD_LEN) {
            throw new FrameFormatException("Payload length exceeds limit: " + payloadLenLong);
        }
        int payloadLen = (int) payloadLenLong;
        int expectedTotal = HEADER_SIZE + payloadLen + TRAILER_SIZE;
        if (raw.length != expectedTotal) {
            throw new FrameFormatException("Frame size mismatch: got " + raw.length + ", expected " + expectedTotal);
        }
        int bodyLen = HEADER_SIZE + payloadLen;
        int expectedCrc = getU32LE(raw, bodyLen);
        int actualCrc = crc32(raw, 0, bodyLen);
        if (actualCrc != expectedCrc) {
            throw new FrameFormatException(
                    "NKNS frame CRC-32 mismatch: expected " + hexU32(expectedCrc) + ", got " + hexU32(actualCrc));
        }
        byte[] payload = Arrays.copyOfRange(raw, HEADER_SIZE, bodyLen);
        return new NknsFrame(ver, flags, opcode, seq, payload);
    }

    /**
     * Reads one framed NKNS v1 message from {@code transport}, scanning past
     * any leading non-frame bytes until "NKNS" magic is synced.
     */
    public static NknsFrame readFrame(ByteStreamTransport transport, int timeoutMs) throws IOException {
        long deadlineNs = System.nanoTime() + (long) Math.max(1, timeoutMs) * 1_000_000L;
        byte[] one = new byte[1];
        int state = 0;
        int skipped = 0;

        while (state < 4) {
            int remMs = remainingTimeoutMs(deadlineNs);
            if (remMs <= 0) {
                throw new SocketTimeoutException("Timeout waiting for NKNS frame header");
            }
            int n = transport.read(one, 0, 1, remMs);
            if (n < 0) {
                throw new EOFException("Transport closed while waiting for NKNS magic");
            }
            if (n == 0) {
                continue;
            }
            byte b = one[0];
            if (state == 0) {
                state = (b == 'N') ? 1 : 0;
            } else if (state == 1) {
                if (b == 'K') {
                    state = 2;
                } else if (b == 'N') {
                    state = 1;
                } else {
                    state = 0;
                }
            } else if (state == 2) {
                if (b == 'N') {
                    state = 3;
                } else {
                    state = 0;
                }
            } else if (state == 3) {
                if (b == 'S') {
                    state = 4;
                } else if (b == 'K') {
                    state = 2;
                } else if (b == 'N') {
                    state = 1;
                } else {
                    state = 0;
                }
            }
            if (state < 4) {
                skipped++;
                if (skipped > MAX_RESYNC_BYTES) {
                    throw new FrameFormatException("Exceeded resync limit without finding NKNS magic");
                }
            }
        }

        byte[] header = new byte[HEADER_SIZE];
        System.arraycopy(MAGIC, 0, header, 0, 4);
        readExact(transport, header, 4, HEADER_SIZE - 4, deadlineNs);

        int ver = header[4] & 0xFF;
        if (ver != VERSION) {
            throw new FrameFormatException("Unsupported NKNS version: " + ver);
        }
        int flags = header[5] & 0xFF;
        int opcode = getU16LE(header, 6);
        int seq = getU32LE(header, 8);
        long payloadLenLong = getU32UnsignedLE(header, 12);
        if (payloadLenLong > MAX_PAYLOAD_LEN) {
            throw new FrameFormatException("Payload length exceeds limit: " + payloadLenLong);
        }
        int payloadLen = (int) payloadLenLong;

        byte[] bodyAndCrc = new byte[payloadLen + TRAILER_SIZE];
        readExact(transport, bodyAndCrc, 0, bodyAndCrc.length, deadlineNs);

        CRC32 crc = new CRC32();
        crc.update(header, 0, HEADER_SIZE);
        if (payloadLen > 0) {
            crc.update(bodyAndCrc, 0, payloadLen);
        }
        int actualCrc = (int) crc.getValue();
        int expectedCrc = getU32LE(bodyAndCrc, payloadLen);
        if (actualCrc != expectedCrc) {
            throw new FrameFormatException(
                    "NKNS frame CRC-32 mismatch: expected " + hexU32(expectedCrc) + ", got " + hexU32(actualCrc));
        }

        byte[] payload = Arrays.copyOf(bodyAndCrc, payloadLen);
        return new NknsFrame(ver, flags, opcode, seq, payload);
    }

    private static void readExact(ByteStreamTransport transport, byte[] dst, int off, int len, long deadlineNs)
            throws IOException {
        int pos = 0;
        while (pos < len) {
            int remMs = remainingTimeoutMs(deadlineNs);
            if (remMs <= 0) {
                throw new SocketTimeoutException("Timeout reading NKNS frame (" + pos + "/" + len + " bytes)");
            }
            int n = transport.read(dst, off + pos, len - pos, remMs);
            if (n < 0) {
                throw new EOFException("Transport closed mid-frame (" + pos + "/" + len + " bytes)");
            }
            pos += n;
        }
    }

    private static int remainingTimeoutMs(long deadlineNs) {
        long diffNs = deadlineNs - System.nanoTime();
        if (diffNs <= 0L) {
            return 0;
        }
        long ms = (diffNs + 999_999L) / 1_000_000L;
        return (int) Math.min(Integer.MAX_VALUE, ms);
    }

    public static String statusName(int code) {
        switch (code) {
            case STATUS_OK:              return "OK";
            case STATUS_BAD_ARG:         return "BAD_ARG";
            case STATUS_UNSUPPORTED:     return "UNSUPPORTED";
            case STATUS_DANGER_BLOCKED:  return "DANGER_BLOCKED";
            case STATUS_CRC_MISMATCH:    return "CRC_MISMATCH";
            case STATUS_IO_ERROR:        return "IO_ERROR";
            case STATUS_VERIFY_FAILED:   return "VERIFY_FAILED";
            case STATUS_MEDIA_NOT_READY: return "MEDIA_NOT_READY";
            case STATUS_FAULT_TRAPPED:   return "FAULT_TRAPPED";
            case STATUS_BAD_IMAGE:       return "BAD_IMAGE";
            default:                     return "UNKNOWN(" + code + ")";
        }
    }

    public static int crc32(byte[] data) {
        return crc32(data, 0, data.length);
    }

    public static int crc32(byte[] data, int off, int len) {
        CRC32 crc = new CRC32();
        crc.update(data, off, len);
        return (int) crc.getValue();
    }

    /** CRC-16-XMODEM: polynomial 0x1021, init 0x0000, non-reflected, xorout 0x0000. */
    public static int crc16Xmodem(byte[] data, int off, int len) {
        int crc = 0x0000;
        int end = off + len;
        for (int i = off; i < end; i++) {
            crc ^= (data[i] & 0xFF) << 8;
            for (int bit = 0; bit < 8; bit++) {
                if ((crc & 0x8000) != 0) {
                    crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
                } else {
                    crc = (crc << 1) & 0xFFFF;
                }
            }
        }
        return crc & 0xFFFF;
    }

    public static byte[] sha256(byte[] data) {
        return sha256(data, 0, data.length);
    }

    public static byte[] sha256(byte[] data, int off, int len) {
        MessageDigest md = newSha256();
        md.update(data, off, len);
        return md.digest();
    }

    public static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    public static String toHex(byte[] bytes) {
        if (bytes == null) {
            return "";
        }
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_CHARS[v >>> 4];
            out[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(out);
    }

    public static String hexU32(int value) {
        return String.format(Locale.US, "0x%08X", value);
    }

    public static String hexU64(long value) {
        return String.format(Locale.US, "0x%016X", value);
    }

    public static int getU16LE(byte[] buf, int off) {
        return (buf[off] & 0xFF) | ((buf[off + 1] & 0xFF) << 8);
    }

    public static int getU32LE(byte[] buf, int off) {
        return (buf[off] & 0xFF)
                | ((buf[off + 1] & 0xFF) << 8)
                | ((buf[off + 2] & 0xFF) << 16)
                | ((buf[off + 3] & 0xFF) << 24);
    }

    public static long getU32UnsignedLE(byte[] buf, int off) {
        return getU32LE(buf, off) & 0xFFFFFFFFL;
    }

    public static long getU64LE(byte[] buf, int off) {
        long lo = getU32UnsignedLE(buf, off);
        long hi = getU32UnsignedLE(buf, off + 4);
        return lo | (hi << 32);
    }

    public static void putU16LE(byte[] buf, int off, int value) {
        buf[off]     = (byte) (value & 0xFF);
        buf[off + 1] = (byte) ((value >>> 8) & 0xFF);
    }

    public static void putU32LE(byte[] buf, int off, int value) {
        buf[off]     = (byte) (value & 0xFF);
        buf[off + 1] = (byte) ((value >>> 8) & 0xFF);
        buf[off + 2] = (byte) ((value >>> 16) & 0xFF);
        buf[off + 3] = (byte) ((value >>> 24) & 0xFF);
    }

    public static void putU64LE(byte[] buf, int off, long value) {
        putU32LE(buf, off, (int) (value & 0xFFFFFFFFL));
        putU32LE(buf, off + 4, (int) ((value >>> 32) & 0xFFFFFFFFL));
    }

    public static final class FrameFormatException extends IOException {
        private static final long serialVersionUID = 1L;

        public FrameFormatException(String message) {
            super(message);
        }
    }
}
