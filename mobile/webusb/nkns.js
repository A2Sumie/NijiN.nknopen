// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 nknopen contributors. Independent project, not affiliated with Nikon.
//
// nkns.js — Pure zero-dependency ES module implementing the NKNS v1 binary
// service protocol, WebUSB CDC-ACM transport, offline EG/LI image validator,
// NKNREC.TXT card-recovery manifest generator, and deterministic MockNKNSDevice.

export const NKNS_MAGIC_BYTES = new Uint8Array([0x4e, 0x4b, 0x4e, 0x53]); // "NKNS"
export const NKNS_VERSION = 0x01;
export const NKNS_HEADER_LEN = 16;
export const NKNS_TRAILER_LEN = 4;
export const NKNS_MAX_PAYLOAD = 65536;

export const FLAG_RESP = 0x01;
export const FLAG_ERR = 0x02;
export const FLAG_MORE = 0x04;

export const STATUS_CODE = Object.freeze({
  OK: 0,
  BAD_ARG: 1,
  UNSUPPORTED: 2,
  DANGER_BLOCKED: 3,
  CRC_MISMATCH: 4,
  IO_ERROR: 5,
  VERIFY_FAILED: 6,
  MEDIA_NOT_READY: 7,
  FAULT_TRAPPED: 8,
  BAD_IMAGE: 9,
});

export const STATUS_NAME = Object.freeze(
  Object.fromEntries(Object.entries(STATUS_CODE).map(([k, v]) => [v, k]))
);

export const OP = Object.freeze({
  HELLO: 0x0001,
  STATUS: 0x0002,
  NOR_READ: 0x0010,
  NOR_HASH: 0x0011,
  NOR_ERASE_UNIT: 0x0012,
  NOR_PROGRAM_PAGE: 0x0013,
  NOR_VERIFY_BOOT: 0x0014,
  NAND_INFO: 0x0020,
  NAND_READ_PHYS: 0x0021,
  NAND_READ_LOGICAL: 0x0022,
  MEM_READ: 0x0030,
  CARD_INFO: 0x0040,
  CARD_RUN_RECOVERY: 0x0041,
});

export const QUAL_LEVEL = Object.freeze({
  0: 'sim',
  1: 'qemu',
  2: 'hw',
});

export const ERASE_FLAG_ALLOW_TAIL_DANGER = 0x00000001;
export const NOR_READ_CHUNK = 4096;
export const NOR_PROGRAM_PAGE_MAX = 256;
export const NAND_MAIN_BYTES = 2048;
export const NAND_OOB_BYTES = 64;
export const NAND_PHYS_PAGE_BYTES = NAND_MAIN_BYTES + NAND_OOB_BYTES; // 2112
export const NAND_MAX_LOGICAL_PAGES = 861 * 64; // 55104

export const USB_VID_DEFAULT = 0x1209;
export const USB_PID_DEFAULT = 0x0001;
export const USB_CLASS_CDC = 0x02;
export const USB_CLASS_CDC_DATA = 0x0a;

export const MODELS = Object.freeze({
  0x01: Object.freeze({
    disc: 0x01,
    name: 'Z9',
    loadAddr: 0x840200000n,
    cardSlot: 'CFexpress slot 1',
    entryChord: 'AF-ON + Vertical AF-ON + Shutter full (unlock vertical lock)',
    norSize: 0x8000000,
    norUnit: 0x20000,
    totalUnits: 1024,
    bootUnits: 11,
    norBootEnd: 0x160000,
    egStartUnit: 11,
    egEndUnit: 715,
    norEgEnd: 0x5980000,
    tailStartUnit: 716,
    tailEndUnit: 1023,
  }),
  0x02: Object.freeze({
    disc: 0x02,
    name: 'Z8',
    loadAddr: 0x840200000n,
    cardSlot: 'CFexpress (slot 1/B)',
    entryChord: 'ISO + AF-ON + Shutter full',
    norSize: 0x8000000,
    norUnit: 0x10000,
    totalUnits: 2048,
    bootUnits: 22,
    norBootEnd: 0x160000,
    egStartUnit: 22,
    egEndUnit: 1431,
    norEgEnd: 0x5980000,
    tailStartUnit: 1432,
    tailEndUnit: 2047,
  }),
  0x03: Object.freeze({
    disc: 0x03,
    name: 'Zf',
    loadAddr: 0x840200000n,
    cardSlot: 'SD (slot 1)',
    entryChord: 'i + Delete + OK',
    norSize: 0x8000000,
    norUnit: 0x10000,
    totalUnits: 2048,
    bootUnits: 22,
    norBootEnd: 0x160000,
    egStartUnit: 22,
    egEndUnit: 1431,
    norEgEnd: 0x5980000,
    tailStartUnit: 1432,
    tailEndUnit: 2047,
  }),
  0x04: Object.freeze({
    disc: 0x04,
    name: 'Z6III',
    loadAddr: 0x840200000n,
    cardSlot: 'CFexpress (slot 1)',
    entryChord: 'ISO + AF-ON + Shutter full',
    norSize: 0x8000000,
    norUnit: 0x20000,
    totalUnits: 1024,
    bootUnits: 11,
    norBootEnd: 0x160000,
    egStartUnit: 11,
    egEndUnit: 715,
    norEgEnd: 0x5980000,
    tailStartUnit: 716,
    tailEndUnit: 1023,
  }),
  0x05: Object.freeze({
    disc: 0x05,
    name: 'Z50II',
    loadAddr: 0x840200000n,
    cardSlot: 'SD (single)',
    entryChord: 'Picture Control + AE-AF lock + Shutter full',
    norSize: 0x8000000,
    norUnit: 0x10000,
    totalUnits: 2048,
    bootUnits: 22,
    norBootEnd: 0x160000,
    egStartUnit: 22,
    egEndUnit: 1431,
    norEgEnd: 0x5980000,
    tailStartUnit: 1432,
    tailEndUnit: 2047,
  }),
  0x06: Object.freeze({
    disc: 0x06,
    name: 'ZR',
    loadAddr: 0x800200000n,
    cardSlot: 'CFexpress only',
    entryChord: 'Fn1 (top) + Front REC + Playback',
    norSize: 0x8000000,
    norUnit: 0x20000,
    totalUnits: 1024,
    bootUnits: 11,
    norBootEnd: 0x160000,
    egStartUnit: 11,
    egEndUnit: 799,
    norEgEnd: 0x6400000,
    tailStartUnit: 800,
    tailEndUnit: 1023,
  }),
  0x07: Object.freeze({
    disc: 0x07,
    name: 'Z5II',
    loadAddr: 0x840200000n,
    cardSlot: 'SD slot 2',
    entryChord: 'Monitor-mode (M) + AF-ON + Shutter full',
    norSize: 0x8000000,
    norUnit: 0x10000,
    totalUnits: 2048,
    bootUnits: 22,
    norBootEnd: 0x160000,
    egStartUnit: 22,
    egEndUnit: 1431,
    norEgEnd: 0x5980000,
    tailStartUnit: 1432,
    tailEndUnit: 2047,
  }),
});

export function getModelByName(name) {
  const target = String(name || '').trim().toUpperCase();
  for (const m of Object.values(MODELS)) {
    if (m.name.toUpperCase() === target) return m;
  }
  return null;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export class NKNSError extends Error {
  constructor(code, message, extra = {}) {
    const label = STATUS_NAME[code] || `CODE_${code}`;
    super(message ? `${label}: ${message}` : label);
    this.name = 'NKNSError';
    this.code = code;
    this.codeName = label;
    Object.assign(this, extra);
  }
}

// ---------------------------------------------------------------------------
// Hex & Byte Helpers
// ---------------------------------------------------------------------------

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexU32(val) {
  return '0x' + ((val >>> 0).toString(16).padStart(8, '0'));
}

export function concatChunks(chunks, totalBytes = null) {
  const len = totalBytes == null
    ? chunks.reduce((acc, c) => acc + c.byteLength, 0)
    : totalBytes;
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function asUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  throw new TypeError('Expected Uint8Array or ArrayBuffer');
}

// Coalesces small 2KB-4KB transfers into ~1 MiB slabs to avoid creating tens
// of thousands of tiny TypedArrays on mobile while keeping peak RAM bounded.
class ChunkCollector {
  constructor(slabSize = 1024 * 1024) {
    this.slabSize = slabSize;
    this.slabs = [];
    this.current = new Uint8Array(slabSize);
    this.used = 0;
    this.totalBytes = 0;
  }

  push(bytes) {
    let off = 0;
    while (off < bytes.length) {
      const avail = this.slabSize - this.used;
      const take = Math.min(avail, bytes.length - off);
      this.current.set(bytes.subarray(off, off + take), this.used);
      this.used += take;
      off += take;
      this.totalBytes += take;
      if (this.used === this.slabSize) {
        this.slabs.push(this.current);
        this.current = new Uint8Array(this.slabSize);
        this.used = 0;
      }
    }
  }

  finish() {
    if (this.used > 0) {
      this.slabs.push(this.current.subarray(0, this.used));
      this.used = 0;
    }
    this.current = null;
    return this.slabs;
  }
}

// ---------------------------------------------------------------------------
// IEEE 802.3 CRC-32 & CRC-16-XMODEM
// ---------------------------------------------------------------------------

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

export class CRC32Hasher {
  constructor() {
    this._crc = 0xffffffff;
  }

  update(data) {
    const bytes = asUint8Array(data);
    let c = this._crc;
    for (let i = 0; i < bytes.length; i++) {
      c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    }
    this._crc = c >>> 0;
    return this;
  }

  digest() {
    return (this._crc ^ 0xffffffff) >>> 0;
  }

  hex() {
    return this.digest().toString(16).padStart(8, '0');
  }
}

export function crc32(data) {
  return new CRC32Hasher().update(data).digest();
}

export function crc16Xmodem(data) {
  const bytes = asUint8Array(data);
  let crc = 0x0000;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= (bytes[i] << 8);
    for (let bit = 0; bit < 8; bit++) {
      if (crc & 0x8000) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc & 0xffff;
}

// ---------------------------------------------------------------------------
// SHA-256: Streaming Pure-JS FIPS 180-4 + WebCrypto Fast Path
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class SHA256Hasher {
  constructor() {
    this._h0 = 0x6a09e667;
    this._h1 = 0xbb67ae85;
    this._h2 = 0x3c6ef372;
    this._h3 = 0xa54ff53a;
    this._h4 = 0x510e527f;
    this._h5 = 0x9b05688c;
    this._h6 = 0x1f83d9ab;
    this._h7 = 0x5be0cd19;
    this._buf = new Uint8Array(64);
    this._bufLen = 0;
    this._totalBytes = 0;
    this._w = new Uint32Array(64);
    this._finalized = false;
    this._digest = null;
  }

  _compress(block, offset) {
    const w = this._w;
    for (let i = 0; i < 16; i++) {
      const p = offset + i * 4;
      w[i] = ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const v15 = w[i - 15];
      const s0 = (((v15 >>> 7) | (v15 << 25)) ^ ((v15 >>> 18) | (v15 << 14)) ^ (v15 >>> 3)) >>> 0;
      const v2 = w[i - 2];
      const s1 = (((v2 >>> 17) | (v2 << 15)) ^ ((v2 >>> 19) | (v2 << 13)) ^ (v2 >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = this._h0;
    let b = this._h1;
    let c = this._h2;
    let d = this._h3;
    let e = this._h4;
    let f = this._h5;
    let g = this._h6;
    let h = this._h7;

    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    this._h0 = (this._h0 + a) >>> 0;
    this._h1 = (this._h1 + b) >>> 0;
    this._h2 = (this._h2 + c) >>> 0;
    this._h3 = (this._h3 + d) >>> 0;
    this._h4 = (this._h4 + e) >>> 0;
    this._h5 = (this._h5 + f) >>> 0;
    this._h6 = (this._h6 + g) >>> 0;
    this._h7 = (this._h7 + h) >>> 0;
  }

  update(data) {
    if (this._finalized) throw new Error('SHA256Hasher already finalized');
    const bytes = asUint8Array(data);
    let off = 0;
    this._totalBytes += bytes.length;

    if (this._bufLen > 0) {
      const need = 64 - this._bufLen;
      if (bytes.length < need) {
        this._buf.set(bytes, this._bufLen);
        this._bufLen += bytes.length;
        return this;
      }
      this._buf.set(bytes.subarray(0, need), this._bufLen);
      this._compress(this._buf, 0);
      this._bufLen = 0;
      off = need;
    }

    while (off + 64 <= bytes.length) {
      this._compress(bytes, off);
      off += 64;
    }

    if (off < bytes.length) {
      this._buf.set(bytes.subarray(off), 0);
      this._bufLen = bytes.length - off;
    }
    return this;
  }

  digestBytes() {
    if (this._finalized) return this._digest.slice();
    this._finalized = true;

    const totalBits = BigInt(this._totalBytes) * 8n;
    const padLen = (this._bufLen < 56) ? (56 - this._bufLen) : (120 - this._bufLen);
    const tail = new Uint8Array(padLen + 8);
    tail[0] = 0x80;
    const dv = new DataView(tail.buffer);
    dv.setUint32(padLen, Number((totalBits >> 32n) & 0xffffffffn), false);
    dv.setUint32(padLen + 4, Number(totalBits & 0xffffffffn), false);

    let off = 0;
    if (this._bufLen > 0) {
      const need = 64 - this._bufLen;
      this._buf.set(tail.subarray(0, need), this._bufLen);
      this._compress(this._buf, 0);
      off = need;
    }
    while (off < tail.length) {
      this._compress(tail, off);
      off += 64;
    }

    const out = new Uint8Array(32);
    const outDv = new DataView(out.buffer);
    outDv.setUint32(0, this._h0, false);
    outDv.setUint32(4, this._h1, false);
    outDv.setUint32(8, this._h2, false);
    outDv.setUint32(12, this._h3, false);
    outDv.setUint32(16, this._h4, false);
    outDv.setUint32(20, this._h5, false);
    outDv.setUint32(24, this._h6, false);
    outDv.setUint32(28, this._h7, false);
    this._digest = out;
    return out.slice();
  }

  digestHex() {
    return bytesToHex(this.digestBytes());
  }
}

export function sha256Sync(data) {
  return new SHA256Hasher().update(data).digestBytes();
}

export async function sha256Bytes(data) {
  const bytes = asUint8Array(data);
  if (globalThis.crypto && globalThis.crypto.subtle && typeof globalThis.crypto.subtle.digest === 'function') {
    try {
      const view = (bytes.buffer instanceof ArrayBuffer)
        ? bytes
        : bytes.slice();
      const buf = await globalThis.crypto.subtle.digest('SHA-256', view);
      return new Uint8Array(buf);
    } catch {
      // Fall back to pure-JS implementation in non-secure contexts.
    }
  }
  return sha256Sync(bytes);
}

export async function sha256Hex(data) {
  return bytesToHex(await sha256Bytes(data));
}

// ---------------------------------------------------------------------------
// NKNS v1 Binary Framing
// ---------------------------------------------------------------------------

export function encodeFrame({ opcode, seq = 0, flags = 0, payload = null }) {
  const body = payload ? asUint8Array(payload) : new Uint8Array(0);
  if (body.length > NKNS_MAX_PAYLOAD) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, `payload length ${body.length} exceeds ${NKNS_MAX_PAYLOAD}`);
  }
  const frame = new Uint8Array(NKNS_HEADER_LEN + body.length + NKNS_TRAILER_LEN);
  frame.set(NKNS_MAGIC_BYTES, 0);
  const dv = new DataView(frame.buffer);
  dv.setUint8(4, NKNS_VERSION);
  dv.setUint8(5, flags & 0xff);
  dv.setUint16(6, opcode & 0xffff, true);
  dv.setUint32(8, seq >>> 0, true);
  dv.setUint32(12, body.length >>> 0, true);
  if (body.length > 0) {
    frame.set(body, NKNS_HEADER_LEN);
  }
  const sum = crc32(frame.subarray(0, NKNS_HEADER_LEN + body.length));
  dv.setUint32(NKNS_HEADER_LEN + body.length, sum, true);
  return frame;
}

export function decodeFrame(raw) {
  const bytes = asUint8Array(raw);
  if (bytes.length < NKNS_HEADER_LEN + NKNS_TRAILER_LEN) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, `truncated frame (${bytes.length}B)`);
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== NKNS_MAGIC_BYTES[i]) {
      throw new NKNSError(STATUS_CODE.BAD_ARG, 'invalid NKNS magic');
    }
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = dv.getUint8(4);
  if (version !== NKNS_VERSION) {
    throw new NKNSError(STATUS_CODE.UNSUPPORTED, `unsupported NKNS version ${version}`);
  }
  const flags = dv.getUint8(5);
  const opcode = dv.getUint16(6, true);
  const seq = dv.getUint32(8, true);
  const payloadLen = dv.getUint32(12, true);
  if (payloadLen > NKNS_MAX_PAYLOAD) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, `payload length ${payloadLen} exceeds max`);
  }
  const expectedTotal = NKNS_HEADER_LEN + payloadLen + NKNS_TRAILER_LEN;
  if (bytes.length < expectedTotal) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, `frame shorter than header payloadLen (${bytes.length} < ${expectedTotal})`);
  }
  const actualCrc = crc32(bytes.subarray(0, NKNS_HEADER_LEN + payloadLen));
  const expectedCrc = dv.getUint32(NKNS_HEADER_LEN + payloadLen, true);
  if (actualCrc !== expectedCrc) {
    throw new NKNSError(
      STATUS_CODE.CRC_MISMATCH,
      `frame CRC mismatch: got ${hexU32(actualCrc)}, expected ${hexU32(expectedCrc)}`
    );
  }
  const payload = bytes.slice(NKNS_HEADER_LEN, NKNS_HEADER_LEN + payloadLen);
  return { version, flags, opcode, seq, payloadLen, payload, crc32: actualCrc, totalLength: expectedTotal };
}

export function encodeErrorPayload(statusCode, detail = '') {
  const msgBytes = textEncoder.encode(detail);
  const out = new Uint8Array(4 + msgBytes.length);
  new DataView(out.buffer).setUint32(0, statusCode >>> 0, true);
  out.set(msgBytes, 4);
  return out;
}

export function decodeErrorPayload(payload) {
  if (payload.length < 4) {
    return { statusCode: STATUS_CODE.IO_ERROR, detail: 'truncated error payload' };
  }
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const statusCode = dv.getUint32(0, true);
  const detail = payload.length > 4 ? textDecoder.decode(payload.subarray(4)) : '';
  return { statusCode, detail };
}

export class FrameReader {
  constructor() {
    this._buf = new Uint8Array(8192);
    this._head = 0;
    this._tail = 0;
    this.droppedNoiseBytes = 0;
  }

  reset() {
    this._head = 0;
    this._tail = 0;
  }

  get bufferedBytes() {
    return this._tail - this._head;
  }

  _append(chunk) {
    const bytes = asUint8Array(chunk);
    if (bytes.length === 0) return;
    const active = this._tail - this._head;
    if (this._buf.length - this._tail < bytes.length) {
      if (this._buf.length - active >= bytes.length) {
        this._buf.copyWithin(0, this._head, this._tail);
        this._head = 0;
        this._tail = active;
      } else {
        let nextCap = this._buf.length;
        while (nextCap < active + bytes.length) nextCap *= 2;
        const grown = new Uint8Array(nextCap);
        grown.set(this._buf.subarray(this._head, this._tail), 0);
        this._buf = grown;
        this._head = 0;
        this._tail = active;
      }
    }
    this._buf.set(bytes, this._tail);
    this._tail += bytes.length;
  }

  _findMagic() {
    for (let i = this._head; i <= this._tail - 4; i++) {
      if (
        this._buf[i] === 0x4e &&
        this._buf[i + 1] === 0x4b &&
        this._buf[i + 2] === 0x4e &&
        this._buf[i + 3] === 0x53
      ) {
        return i;
      }
    }
    return -1;
  }

  // Pushes bytes and returns all complete decoded frames.
  // Throws NKNSError(CRC_MISMATCH) immediately if a framed packet fails CRC-32.
  push(chunk) {
    this._append(chunk);
    const frames = [];

    while (true) {
      const avail = this._tail - this._head;
      if (avail < 4) break;

      const magicPos = this._findMagic();
      if (magicPos < 0) {
        // Retain up to 3 trailing bytes that could start "NKNS".
        const discard = Math.max(0, avail - 3);
        this._head += discard;
        this.droppedNoiseBytes += discard;
        break;
      }
      if (magicPos > this._head) {
        this.droppedNoiseBytes += (magicPos - this._head);
        this._head = magicPos;
      }

      if (this._tail - this._head < NKNS_HEADER_LEN) break;

      const dv = new DataView(this._buf.buffer, this._head, this._tail - this._head);
      const version = dv.getUint8(4);
      const payloadLen = dv.getUint32(12, true);
      if (version !== NKNS_VERSION || payloadLen > NKNS_MAX_PAYLOAD) {
        // Resync past a false "NKNS" sequence inside UART text.
        this._head += 4;
        this.droppedNoiseBytes += 4;
        continue;
      }

      const totalLen = NKNS_HEADER_LEN + payloadLen + NKNS_TRAILER_LEN;
      if (this._tail - this._head < totalLen) break;

      const rawSlice = this._buf.subarray(this._head, this._head + totalLen);
      this._head += totalLen;
      if (this._head === this._tail) {
        this._head = 0;
        this._tail = 0;
      }
      frames.push(decodeFrame(rawSlice));
    }

    return frames;
  }
}

// ---------------------------------------------------------------------------
// Unpacked Firmware Validation & Offline NKNREC.TXT Manifest Generator
// ---------------------------------------------------------------------------

function hasEncryptedSpacePaddingAt0x260(bytes) {
  if (bytes.length < 0x280) return false;
  for (let i = 0x260; i < 0x280; i++) {
    if (bytes[i] !== 0x20) return false;
  }
  return true;
}

export function validateEG(inputBytes, maxEgWindowBytes = 0x5820000) {
  const bytes = asUint8Array(inputBytes);
  if (bytes.length === 0) {
    return { valid: false, error: 'Image is empty (0 bytes)' };
  }
  if (bytes.length >= 0x8000000) {
    return { valid: false, error: `Image size ${bytes.length} >= 128 MiB limit` };
  }
  if (bytes.length < 4) {
    return { valid: false, error: 'Image shorter than 4-byte AArch64 entry instruction' };
  }

  // Reject Linux NISI volume accidentally picked as EG.
  if (bytes[0] === 0x4e && bytes[1] === 0x49 && bytes[2] === 0x53 && bytes[3] === 0x49) {
    return { valid: false, error: 'Image begins with "NISI" (Linux NAND LI volume, not NOR EG)' };
  }

  // Reject Nikon encrypted outer container (608B header with 32B space padding at 0x260).
  if (hasEncryptedSpacePaddingAt0x260(bytes)) {
    return { valid: false, error: 'Detected encrypted Nikon update container (0x260 space header); unpack EG first' };
  }

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const firstWord = dv.getUint32(0, true);
  if (firstWord === 0x00000000 || firstWord === 0xffffffff) {
    return { valid: false, error: `Invalid AArch64 first word ${hexU32(firstWord)}` };
  }
  const op0 = (firstWord >>> 25) & 0x0f;
  if (op0 === 0 || op0 === 1 || op0 === 3) {
    return {
      valid: false,
      error: `Unallocated AArch64 first word ${hexU32(firstWord)} (op0=${op0}); likely encrypted or non-EG file`,
    };
  }

  let payload = bytes;
  let trailerStripped = false;
  let crc16 = null;
  if (bytes.length >= 6) {
    const candidate = bytes.subarray(0, bytes.length - 2);
    const calc = crc16Xmodem(candidate);
    const stored = (bytes[bytes.length - 2] << 8) | bytes[bytes.length - 1];
    if (calc === stored) {
      payload = candidate;
      trailerStripped = true;
      crc16 = stored;
    }
  }

  if (payload.length === 0 || payload.length > maxEgWindowBytes) {
    return {
      valid: false,
      error: `Payload length ${payload.length} exceeds EG window (${maxEgWindowBytes} bytes)`,
    };
  }

  return {
    valid: true,
    error: null,
    payload,
    originalLength: bytes.length,
    payloadLength: payload.length,
    firstWord,
    op0,
    trailerStripped,
    crc16,
  };
}

export function validateLI(inputBytes) {
  const bytes = asUint8Array(inputBytes);
  if (bytes.length < 2048 || bytes.length >= 0x8000000) {
    return { valid: false, error: `Invalid LI image length (${bytes.length} bytes)` };
  }
  if (bytes[0] !== 0x4e || bytes[1] !== 0x49 || bytes[2] !== 0x53 || bytes[3] !== 0x49) {
    return { valid: false, error: 'LI image must start with ASCII "NISI"' };
  }
  let payload = bytes;
  let trailerStripped = false;
  let crc16 = null;
  const rem = bytes.length % NAND_MAIN_BYTES;
  if (rem === 2) {
    const candidate = bytes.subarray(0, bytes.length - 2);
    const calc = crc16Xmodem(candidate);
    const stored = (bytes[bytes.length - 2] << 8) | bytes[bytes.length - 1];
    if (calc !== stored) {
      return { valid: false, error: 'LI image length % 2048 == 2 but CRC-16-XMODEM trailer mismatches' };
    }
    payload = candidate;
    trailerStripped = true;
    crc16 = stored;
  } else if (rem !== 0) {
    return { valid: false, error: `LI image length ${bytes.length} is not a multiple of 2048 (+ optional 2B CRC-16)` };
  }

  const pageCount = payload.length / NAND_MAIN_BYTES;
  if (pageCount > NAND_MAX_LOGICAL_PAGES) {
    return { valid: false, error: `LI logical pages ${pageCount} exceeds limit ${NAND_MAX_LOGICAL_PAGES}` };
  }
  return {
    valid: true,
    error: null,
    payload,
    pageCount,
    trailerStripped,
    crc16,
  };
}

export async function generateNknrecManifest({ model = 'Z8', imageName = 'EG_STOCK.BIN', egBytes }) {
  const modelSpec = getModelByName(model);
  if (!modelSpec) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, `unknown EXPEED 7 model "${model}"`);
  }
  const safeName = String(imageName || 'EG_STOCK.BIN').trim().toUpperCase();
  if (!/^[A-Z0-9_]{1,8}(\.[A-Z0-9_]{1,3})?$/.test(safeName)) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, `imageName "${safeName}" must be valid FAT32 8.3 ASCII`);
  }

  const egWindow = modelSpec.norEgEnd - modelSpec.norBootEnd;
  const check = validateEG(egBytes, egWindow);
  if (!check.valid) {
    throw new NKNSError(STATUS_CODE.BAD_IMAGE, check.error);
  }

  const cleanPayload = check.payload;
  const digestHex = await sha256Hex(cleanPayload);
  const text = [
    'NKNREC=1',
    `MODEL=${modelSpec.name}`,
    'ACTION=FLASH_EG',
    `IMAGE=${safeName}`,
    `SHA256=${digestHex}`,
    '',
  ].join('\n');

  if (text.length > 1024) {
    throw new NKNSError(STATUS_CODE.BAD_ARG, 'NKNREC.TXT exceeds 1024-byte contract');
  }

  return {
    manifestText: text,
    manifestBytes: textEncoder.encode(text),
    imageFilename: safeName,
    imageBytes: cleanPayload,
    sha256Hex: digestHex,
    crc32: crc32(cleanPayload),
    model: modelSpec.name,
    validation: check,
  };
}

// ---------------------------------------------------------------------------
// Read-Only Wave-4 Card Artifact Validators (ml_stub.txt / ml_stub.bin / .NKX)
// ---------------------------------------------------------------------------

const Z8_ML_STUB_EXPECTED = Object.freeze({
  NKNSTUB: 1,
  MODEL: 'Z8',
  FW_VER: 'Ver.03.12.00',
  CAVE_OFF: 0x00196000,
  CANARY_OFF: 0x001c0000,
  HOOK_OFF: 0x00d6afb8,
  HOOK_STOCK: 0x97d06b72,
  HOOK_PATCH: 0x97d0ac12,
  GUARD_PREV: 0x941066cc,
  GUARD_NEXT: 0xa9417bf3,
});

function readCStringAscii(bytes, start, maxLen) {
  let end = start;
  const limit = Math.min(bytes.length, start + maxLen);
  while (end < limit && bytes[end] !== 0) end += 1;
  return textDecoder.decode(bytes.subarray(start, end)).trim();
}

export function validateMLStubManifest(inputTextOrBytes, stubBytes = null) {
  const text = typeof inputTextOrBytes === 'string'
    ? inputTextOrBytes
    : textDecoder.decode(asUint8Array(inputTextOrBytes));
  const kv = {};
  for (const rawLine of text.replace(/\r\n/g, '\n').split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) {
      return { valid: false, error: `Invalid manifest line: "${line}"` };
    }
    kv[line.slice(0, eq).trim().toUpperCase()] = line.slice(eq + 1).trim();
  }
  const req = [
    'NKNSTUB', 'MODEL', 'FW_VER', 'STUB_FILE', 'STUB_SIZE', 'STUB_CRC32',
    'CAVE_OFF', 'CANARY_OFF', 'HOOK_OFF', 'HOOK_STOCK', 'HOOK_PATCH',
    'GUARD_PREV', 'GUARD_NEXT',
  ];
  for (const k of req) {
    if (!kv[k]) return { valid: false, error: `Missing required manifest key: ${k}` };
  }
  const parseU32 = (k) => {
    const n = Number(kv[k]);
    if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) return null;
    return n >>> 0;
  };
  const nknstub = parseU32('NKNSTUB');
  const stubSize = parseU32('STUB_SIZE');
  const stubCrc = parseU32('STUB_CRC32');
  const caveOff = parseU32('CAVE_OFF');
  const canaryOff = parseU32('CANARY_OFF');
  const hookOff = parseU32('HOOK_OFF');
  const hookStock = parseU32('HOOK_STOCK');
  const hookPatch = parseU32('HOOK_PATCH');
  const guardPrev = parseU32('GUARD_PREV');
  const guardNext = parseU32('GUARD_NEXT');

  if (nknstub !== Z8_ML_STUB_EXPECTED.NKNSTUB) return { valid: false, error: `Unsupported NKNSTUB=${kv.NKNSTUB}` };
  if (kv.MODEL.toUpperCase() !== Z8_ML_STUB_EXPECTED.MODEL) return { valid: false, error: `Unsupported MODEL=${kv.MODEL}` };
  if (kv.FW_VER !== Z8_ML_STUB_EXPECTED.FW_VER) return { valid: false, error: `Unsupported FW_VER=${kv.FW_VER}` };
  if (stubSize == null || stubSize === 0 || stubSize > 4096 || (stubSize & 3) !== 0) {
    return { valid: false, error: `STUB_SIZE=${kv.STUB_SIZE} out of Cave #0 4096 B / 4-byte aligned bounds` };
  }
  if (stubCrc == null) return { valid: false, error: `Invalid STUB_CRC32=${kv.STUB_CRC32}` };
  if (caveOff !== Z8_ML_STUB_EXPECTED.CAVE_OFF || canaryOff !== Z8_ML_STUB_EXPECTED.CANARY_OFF ||
      hookOff !== Z8_ML_STUB_EXPECTED.HOOK_OFF || hookStock !== Z8_ML_STUB_EXPECTED.HOOK_STOCK ||
      hookPatch !== Z8_ML_STUB_EXPECTED.HOOK_PATCH || guardPrev !== Z8_ML_STUB_EXPECTED.GUARD_PREV ||
      guardNext !== Z8_ML_STUB_EXPECTED.GUARD_NEXT) {
    return { valid: false, error: 'Z 8 v3.12 surgical Cave #0 / guard / hook constant mismatch' };
  }

  let stubMatched = null;
  if (stubBytes != null) {
    const sb = asUint8Array(stubBytes);
    if (sb.length !== stubSize) {
      return { valid: false, error: `ml_stub.bin size ${sb.length} B != manifest STUB_SIZE ${stubSize} B` };
    }
    const gotCrc = crc32(sb);
    if (gotCrc !== stubCrc) {
      return { valid: false, error: `ml_stub.bin CRC-32 ${hexU32(gotCrc)} != manifest ${hexU32(stubCrc)}` };
    }
    stubMatched = true;
  }

  return {
    valid: true,
    error: null,
    kind: 'ML_STUB_MANIFEST',
    model: kv.MODEL,
    fwVer: kv.FW_VER,
    stubFile: kv.STUB_FILE,
    stubSize,
    stubCrc32: stubCrc,
    stubCrc32Hex: hexU32(stubCrc),
    stubMatched,
  };
}

export function validateNKNExt(inputBytes) {
  const bytes = asUint8Array(inputBytes);
  if (bytes.length < 128) {
    return { valid: false, error: `NKNX too short (${bytes.length} B < 128 B header)` };
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint32(0x00, true);
  if (magic !== 0x584e4b4e) { // "NKNX" LE
    return { valid: false, error: `Bad NKNX magic ${hexU32(magic)}` };
  }
  const abiVer = dv.getUint16(0x04, true);
  const hdrSize = dv.getUint16(0x06, true);
  if (abiVer !== 1 || hdrSize !== 128) {
    return { valid: false, error: `Unsupported NKNX abi_ver=${abiVer} hdr_size=${hdrSize}` };
  }
  const storedHdrCrc = dv.getUint32(0x7c, true);
  const calcHdrCrc = crc32(bytes.subarray(0, 0x7c));
  if (calcHdrCrc !== storedHdrCrc) {
    return { valid: false, error: `NKNX header CRC-32 mismatch (${hexU32(calcHdrCrc)} != ${hexU32(storedHdrCrc)})` };
  }
  const extId = dv.getUint32(0x08, true);
  const extKind = dv.getUint32(0x0c, true);
  const payloadSize = dv.getUint32(0x2c, true);
  const storedPayCrc = dv.getUint32(0x30, true);
  if (extId === 0 || extKind < 1 || extKind > 5) {
    return { valid: false, error: `Invalid NKNX ext_id=${hexU32(extId)} ext_kind=${extKind}` };
  }
  if (payloadSize === 0 || 128 + payloadSize > bytes.length) {
    return { valid: false, error: `NKNX truncated (${bytes.length} B < ${128 + payloadSize} B)` };
  }
  const calcPayCrc = crc32(bytes.subarray(128, 128 + payloadSize));
  if (calcPayCrc !== storedPayCrc) {
    return { valid: false, error: `NKNX payload CRC-32 mismatch (${hexU32(calcPayCrc)} != ${hexU32(storedPayCrc)})` };
  }
  const extIdAscii = textDecoder.decode(bytes.subarray(0x08, 0x0c));
  const displayName = readCStringAscii(bytes, 0x38, 28);
  const shortTag = readCStringAscii(bytes, 0x54, 8);
  const versionStr = readCStringAscii(bytes, 0x5c, 16);
  return {
    valid: true,
    error: null,
    kind: 'NKNX',
    abiVer,
    extId,
    extIdAscii,
    extKind,
    payloadSize,
    headerCrc32: storedHdrCrc,
    headerCrc32Hex: hexU32(storedHdrCrc),
    payloadCrc32: storedPayCrc,
    payloadCrc32Hex: hexU32(storedPayCrc),
    displayName,
    shortTag,
    versionStr,
    isSubjEye: extIdAscii.toUpperCase() === 'SEYE',
  };
}

// ---------------------------------------------------------------------------
// WebUSB CDC-ACM Transport (Android Chrome / Desktop Chrome)
// ---------------------------------------------------------------------------

export class WebUSBCDCTransport {
  constructor(options = {}) {
    this.vendorId = options.vendorId ?? USB_VID_DEFAULT;
    this.productId = options.productId ?? USB_PID_DEFAULT;
    this.baudRate = options.baudRate ?? 115200;
    this.device = null;
    this.ctrlInterface = 0;
    this.dataInterface = 1;
    this.inEndpoint = null;
    this.outEndpoint = null;
    this.inPacketSize = 64;
    this._open = false;
  }

  static isSupported() {
    return typeof navigator !== 'undefined' && Boolean(navigator.usb);
  }

  get isOpen() {
    return this._open && Boolean(this.device && this.device.opened);
  }

  get label() {
    if (!this.device) return 'WebUSB (disconnected)';
    const vid = this.device.vendorId.toString(16).padStart(4, '0');
    const pid = this.device.productId.toString(16).padStart(4, '0');
    const prod = this.device.productName || 'CDC-ACM Device';
    return `${prod} (${vid}:${pid})`;
  }

  async connect() {
    if (!WebUSBCDCTransport.isSupported()) {
      const hint = (typeof globalThis.isSecureContext === 'boolean' && !globalThis.isSecureContext)
        ? 'WebUSB requires HTTPS or http://localhost (secure context)'
        : 'WebUSB is unavailable in this browser (use Android Chrome or desktop Chromium)';
      throw new NKNSError(STATUS_CODE.UNSUPPORTED, hint);
    }

    const filters = [
      { vendorId: this.vendorId, productId: this.productId },
      { classCode: USB_CLASS_CDC },
    ];
    this.device = await navigator.usb.requestDevice({ filters });
    await this.device.open();

    if (this.device.configuration === null) {
      await this.device.selectConfiguration(1);
    }

    // Locate CDC Control (class 0x02) and CDC Data (class 0x0A) interfaces + Bulk endpoints.
    let ctrlIf = null;
    let dataIf = null;
    let inEp = null;
    let outEp = null;
    let inPkt = 64;

    const ifaces = this.device.configuration.interfaces;
    for (const iface of ifaces) {
      for (const alt of iface.alternates) {
        if (alt.interfaceClass === USB_CLASS_CDC && ctrlIf === null) {
          ctrlIf = iface.interfaceNumber;
        }
        if (alt.interfaceClass === USB_CLASS_CDC_DATA || alt.endpoints.some((e) => e.type === 'bulk')) {
          const foundIn = alt.endpoints.find((e) => e.type === 'bulk' && e.direction === 'in');
          const foundOut = alt.endpoints.find((e) => e.type === 'bulk' && e.direction === 'out');
          if (foundIn && foundOut) {
            dataIf = iface.interfaceNumber;
            inEp = foundIn.endpointNumber;
            outEp = foundOut.endpointNumber;
            inPkt = foundIn.packetSize || 64;
          }
        }
      }
    }

    if (inEp === null || outEp === null) {
      await this.close().catch(() => {});
      throw new NKNSError(STATUS_CODE.IO_ERROR, 'Selected USB device exposes no CDC-ACM Bulk IN/OUT endpoints');
    }

    this.ctrlInterface = ctrlIf !== null ? ctrlIf : 0;
    this.dataInterface = dataIf !== null ? dataIf : 1;
    this.inEndpoint = inEp;
    this.outEndpoint = outEp;
    this.inPacketSize = inPkt;

    await this.device.claimInterface(this.ctrlInterface);
    if (this.dataInterface !== this.ctrlInterface) {
      await this.device.claimInterface(this.dataInterface);
    }

    // CDC SET_LINE_CODING (0x20): 115200 8N1 (little-endian baud + 0 stop + 0 parity + 8 bits).
    const lineCoding = new Uint8Array(7);
    const dv = new DataView(lineCoding.buffer);
    dv.setUint32(0, this.baudRate >>> 0, true);
    dv.setUint8(4, 0); // 1 stop bit
    dv.setUint8(5, 0); // no parity
    dv.setUint8(6, 8); // 8 data bits
    await this.device.controlTransferOut(
      {
        requestType: 'class',
        recipient: 'interface',
        request: 0x20,
        value: 0x0000,
        index: this.ctrlInterface,
      },
      lineCoding
    );

    // CDC SET_CONTROL_LINE_STATE (0x22): DTR=1 (bit 0) | RTS=1 (bit 1).
    await this.device.controlTransferOut({
      requestType: 'class',
      recipient: 'interface',
      request: 0x22,
      value: 0x0003,
      index: this.ctrlInterface,
    });

    this._open = true;
  }

  async write(bytes) {
    if (!this.isOpen) throw new NKNSError(STATUS_CODE.IO_ERROR, 'WebUSB transport not open');
    const res = await this.device.transferOut(this.outEndpoint, asUint8Array(bytes));
    if (res.status !== 'ok') {
      throw new NKNSError(STATUS_CODE.IO_ERROR, `USB transferOut failed: ${res.status}`);
    }
  }

  async read(maxBytes = 4096) {
    if (!this.isOpen) throw new NKNSError(STATUS_CODE.IO_ERROR, 'WebUSB transport not open');
    const reqLen = Math.max(this.inPacketSize, maxBytes);
    const res = await this.device.transferIn(this.inEndpoint, reqLen);
    if (res.status === 'stall') {
      await this.device.clearHalt('in', this.inEndpoint);
      return new Uint8Array(0);
    }
    if (res.status !== 'ok') {
      throw new NKNSError(STATUS_CODE.IO_ERROR, `USB transferIn failed: ${res.status}`);
    }
    if (!res.data || res.data.byteLength === 0) return new Uint8Array(0);
    return new Uint8Array(res.data.buffer, res.data.byteOffset, res.data.byteLength);
  }

  async close() {
    this._open = false;
    const dev = this.device;
    this.device = null;
    if (!dev) return;
    try {
      await dev.controlTransferOut({
        requestType: 'class',
        recipient: 'interface',
        request: 0x22,
        value: 0x0000,
        index: this.ctrlInterface,
      });
    } catch { /* best-effort teardown */ }
    try {
      if (this.dataInterface !== this.ctrlInterface) {
        await dev.releaseInterface(this.dataInterface);
      }
      await dev.releaseInterface(this.ctrlInterface);
    } catch { /* best-effort teardown */ }
    try {
      await dev.close();
    } catch { /* best-effort teardown */ }
  }
}

// ---------------------------------------------------------------------------
// MockNKNSDevice — Deterministic In-Browser Virtual Z8 Over Exact NKNS v1 Wire
// ---------------------------------------------------------------------------

export class MockNKNSDevice {
  constructor(options = {}) {
    this.modelDisc = options.modelDisc ?? 0x02; // Z8
    this.qualLevel = options.qualLevel ?? 0;    // 0 = sim
    this.buildTag = options.buildTag ?? 'nknboot-sim-z8-v1.0';
    this.norUnit = options.norUnit ?? 0x10000;  // 64 KiB
    this.bootUnits = options.bootUnits ?? 22;   // 0x000000..0x15ffff (exact Z8 BootFW span)
    this.egUnits = options.egUnits ?? 8;        // 512 KiB demo EG window (0x160000..0x1dffff)
    this.tailUnits = options.tailUnits ?? 2;    // 128 KiB calibration tail
    this.totalUnits = this.bootUnits + this.egUnits + this.tailUnits;
    this.norBootEnd = this.bootUnits * this.norUnit;
    this.norEgEnd = (this.bootUnits + this.egUnits) * this.norUnit;
    this.norSize = this.totalUnits * this.norUnit;

    this.nandBlocks = options.nandBlocks ?? 4;
    this.nandPpb = options.nandPpb ?? 64;
    this.nandPhysPages = this.nandBlocks * this.nandPpb;
    this.logicalPages = options.logicalPages ?? 128;
    this.simulatedDelayMs = options.simulatedDelayMs ?? 0;

    this.nor = new Uint8Array(this.norSize);
    this.nandPhys = new Uint8Array(this.nandPhysPages * NAND_PHYS_PAGE_BYTES);
    this.nandLogical = new Uint8Array(this.logicalPages * NAND_MAIN_BYTES);

    this.norErases = 0;
    this.norPrograms = 0;
    this.lastErr = STATUS_CODE.OK;
    this.cardReady = 1;
    this.nandReady = 1;

    // Test hooks for fault injection / frame chunking.
    this.corruptNextResponseByte = false;
    this.splitResponseAtByte = 0;

    this._open = false;
    this._rxReader = new FrameReader();
    this._txQueue = [];
    this._txWaiters = [];

    this._initDeterministicMedia();
  }

  get isOpen() {
    return this._open;
  }

  get label() {
    const m = MODELS[this.modelDisc];
    return `Mock ${m ? m.name : 'EXPEED7'} (in-browser sim)`;
  }

  _initDeterministicMedia() {
    // 1. BootFW region (0x000000..norBootEnd): deterministic AArch64-like pattern + header marker.
    for (let i = 0; i < this.norBootEnd; i += 4) {
      const v = (0xd503201f ^ ((i * 2654435761) >>> 0)) >>> 0;
      this.nor[i] = v & 0xff;
      this.nor[i + 1] = (v >>> 8) & 0xff;
      this.nor[i + 2] = (v >>> 16) & 0xff;
      this.nor[i + 3] = (v >>> 24) & 0xff;
    }
    this.nor.set(textEncoder.encode('BOOTFW-SIM-Z8'), 0x100);

    // 2. Existing EG region (norBootEnd..norEgEnd): valid AArch64 branch at +0 + deterministic body.
    const egDv = new DataView(this.nor.buffer, this.norBootEnd, this.norEgEnd - this.norBootEnd);
    egDv.setUint32(0, 0x14000040, true); // B +0x100
    for (let i = 4; i < this.norEgEnd - this.norBootEnd; i += 4) {
      egDv.setUint32(i, (0xaa0003e0 ^ i) >>> 0, true);
    }

    // 3. Calibration tail region (norEgEnd..norSize): deterministic calibration signature.
    for (let i = this.norEgEnd; i < this.norSize; i++) {
      this.nor[i] = ((i * 31 + 0x5a) & 0xff);
    }
    this.nor.set(textEncoder.encode('CALIB-TAIL-PROTECTED'), this.norEgEnd);

    // 4. Physical NAND with ANAND superblock at block 0 page 0.
    for (let p = 0; p < this.nandPhysPages; p++) {
      const base = p * NAND_PHYS_PAGE_BYTES;
      for (let j = 0; j < NAND_MAIN_BYTES; j++) {
        this.nandPhys[base + j] = (p + j * 7) & 0xff;
      }
      // OOB: default clean markers
      this.nandPhys.fill(0xff, base + NAND_MAIN_BYTES, base + NAND_PHYS_PAGE_BYTES);
      this.nandPhys[base + NAND_MAIN_BYTES + 1] = 0x04;
    }
    const sbSig = textEncoder.encode('.__ANAND_DEVICE_DRIVER_SIG_TJ__.');
    this.nandPhys.set(sbSig, 0);
    this.nandPhys[NAND_MAIN_BYTES + 0] = 0xff;
    this.nandPhys[NAND_MAIN_BYTES + 1] = 0x08;

    // 5. Logical NAND NISI image.
    for (let lpn = 0; lpn < this.logicalPages; lpn++) {
      const base = lpn * NAND_MAIN_BYTES;
      for (let j = 0; j < NAND_MAIN_BYTES; j++) {
        this.nandLogical[base + j] = ((lpn * 13 + j) & 0xff);
      }
    }
    this.nandLogical.set(textEncoder.encode('NISI'), 0);
    this.nandLogical.set(textEncoder.encode('MOCK-LINUX-VOLUME'), 16);
  }

  async connect() {
    this._open = true;
    this._rxReader.reset();
    this._txQueue.length = 0;
  }

  async close() {
    this._open = false;
    while (this._txWaiters.length > 0) {
      const w = this._txWaiters.shift();
      w.reject(new NKNSError(STATUS_CODE.IO_ERROR, 'MockNKNSDevice closed'));
    }
  }

  _enqueueTx(bytes) {
    let chunk = bytes;
    if (this.corruptNextResponseByte) {
      this.corruptNextResponseByte = false;
      chunk = bytes.slice();
      chunk[chunk.length - 1] ^= 0xff;
    }

    const parts = [];
    if (this.splitResponseAtByte > 0 && chunk.length > this.splitResponseAtByte) {
      parts.push(chunk.subarray(0, this.splitResponseAtByte));
      parts.push(chunk.subarray(this.splitResponseAtByte));
    } else {
      parts.push(chunk);
    }

    for (const part of parts) {
      if (this._txWaiters.length > 0) {
        const w = this._txWaiters.shift();
        w.resolve(part);
      } else {
        this._txQueue.push(part);
      }
    }
  }

  async write(rawBytes) {
    if (!this._open) throw new NKNSError(STATUS_CODE.IO_ERROR, 'MockNKNSDevice not open');
    if (this.simulatedDelayMs > 0) {
      await new Promise((r) => setTimeout(r, this.simulatedDelayMs));
    }
    let frames;
    try {
      frames = this._rxReader.push(rawBytes);
    } catch (err) {
      const code = err instanceof NKNSError ? err.code : STATUS_CODE.CRC_MISMATCH;
      this.lastErr = code;
      this._enqueueTx(encodeFrame({
        opcode: 0,
        seq: 0,
        flags: FLAG_RESP | FLAG_ERR,
        payload: encodeErrorPayload(code, err.message),
      }));
      return;
    }

    for (const req of frames) {
      const resp = this._handleRequest(req);
      this._enqueueTx(resp);
    }
  }

  async read() {
    if (!this._open) throw new NKNSError(STATUS_CODE.IO_ERROR, 'MockNKNSDevice not open');
    if (this._txQueue.length > 0) {
      return this._txQueue.shift();
    }
    return new Promise((resolve, reject) => {
      this._txWaiters.push({ resolve, reject });
    });
  }

  _ok(req, payload) {
    return encodeFrame({
      opcode: req.opcode,
      seq: req.seq,
      flags: FLAG_RESP,
      payload,
    });
  }

  _err(req, code, detail) {
    this.lastErr = code;
    return encodeFrame({
      opcode: req.opcode,
      seq: req.seq,
      flags: FLAG_RESP | FLAG_ERR,
      payload: encodeErrorPayload(code, detail),
    });
  }

  _handleRequest(req) {
    const p = req.payload;
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);

    switch (req.opcode) {
      case OP.HELLO: {
        const out = new Uint8Array(64);
        const odv = new DataView(out.buffer);
        odv.setUint8(0, this.modelDisc);
        odv.setUint8(1, this.qualLevel);
        odv.setUint16(2, 0x00ff, true); // caps_lo: nor+nand+mem+card
        odv.setUint32(4, 0x00000001, true); // caps_hi
        odv.setUint32(8, this.norSize, true);
        odv.setUint32(12, this.norUnit, true);
        odv.setUint32(16, this.norBootEnd, true);
        odv.setUint32(20, this.norEgEnd, true);
        odv.setUint32(24, this.nandBlocks, true);
        odv.setUint32(28, this.nandPpb, true);
        const tagBytes = textEncoder.encode(this.buildTag).subarray(0, 32);
        out.set(tagBytes, 32);
        return this._ok(req, out);
      }

      case OP.STATUS: {
        const out = new Uint8Array(24);
        const odv = new DataView(out.buffer);
        const bootCrc = crc32(this.nor.subarray(0, this.norBootEnd));
        odv.setUint32(0, this.lastErr, true);
        odv.setUint32(4, bootCrc, true);
        odv.setUint32(8, this.norErases, true);
        odv.setUint32(12, this.norPrograms, true);
        odv.setUint32(16, this.cardReady, true);
        odv.setUint32(20, this.nandReady, true);
        return this._ok(req, out);
      }

      case OP.NOR_READ: {
        if (p.length !== 8) return this._err(req, STATUS_CODE.BAD_ARG, 'NOR_READ expects 8B');
        const off = dv.getUint32(0, true);
        const len = dv.getUint32(4, true);
        if (len === 0 || len > NOR_READ_CHUNK || off + len > this.norSize) {
          return this._err(req, STATUS_CODE.BAD_ARG, `NOR_READ out of bounds (${hexU32(off)}+${len})`);
        }
        return this._ok(req, this.nor.subarray(off, off + len));
      }

      case OP.NOR_HASH: {
        if (p.length !== 8) return this._err(req, STATUS_CODE.BAD_ARG, 'NOR_HASH expects 8B');
        const off = dv.getUint32(0, true);
        const len = dv.getUint32(4, true);
        if (off + len > this.norSize) {
          return this._err(req, STATUS_CODE.BAD_ARG, 'NOR_HASH out of bounds');
        }
        const slice = this.nor.subarray(off, off + len);
        const out = new Uint8Array(36);
        new DataView(out.buffer).setUint32(0, crc32(slice), true);
        out.set(sha256Sync(slice), 4);
        return this._ok(req, out);
      }

      case OP.NOR_ERASE_UNIT: {
        if (p.length !== 12) return this._err(req, STATUS_CODE.BAD_ARG, 'NOR_ERASE_UNIT expects 12B');
        const unitIdx = dv.getUint32(0, true);
        const liveCrc = dv.getUint32(4, true);
        const flags = dv.getUint32(8, true);
        if (unitIdx >= this.totalUnits) {
          return this._err(req, STATUS_CODE.BAD_ARG, `unit ${unitIdx} >= ${this.totalUnits}`);
        }
        if (unitIdx < this.bootUnits) {
          return this._err(req, STATUS_CODE.DANGER_BLOCKED, `boot unit ${unitIdx} is permanently locked`);
        }
        const isTail = unitIdx >= (this.bootUnits + this.egUnits);
        if (isTail && (flags & ERASE_FLAG_ALLOW_TAIL_DANGER) === 0) {
          return this._err(req, STATUS_CODE.DANGER_BLOCKED, `tail calibration unit ${unitIdx} requires ALLOW_TAIL_DANGER`);
        }
        const off = unitIdx * this.norUnit;
        const actualCrc = crc32(this.nor.subarray(off, off + this.norUnit));
        if (actualCrc !== liveCrc) {
          return this._err(
            req,
            STATUS_CODE.CRC_MISMATCH,
            `unit ${unitIdx} live CRC mismatch: got ${hexU32(liveCrc)}, actual ${hexU32(actualCrc)}`
          );
        }
        this.nor.fill(0xff, off, off + this.norUnit);
        this.norErases += 1;
        const out = new Uint8Array(8);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, unitIdx, true);
        odv.setUint32(4, 1, true);
        return this._ok(req, out);
      }

      case OP.NOR_PROGRAM_PAGE: {
        if (p.length < 12) return this._err(req, STATUS_CODE.BAD_ARG, 'NOR_PROGRAM_PAGE too short');
        const off = dv.getUint32(0, true);
        const flags = dv.getUint32(4, true);
        const data = p.subarray(8);
        if (
          data.length === 0 ||
          data.length > NOR_PROGRAM_PAGE_MAX ||
          (off & 3) !== 0 ||
          (data.length & 3) !== 0 ||
          ((off & 0xff) + data.length) > 256 ||
          off + data.length > this.norSize
        ) {
          return this._err(req, STATUS_CODE.BAD_ARG, `invalid page program range ${hexU32(off)}+${data.length}`);
        }
        const unitIdx = Math.floor(off / this.norUnit);
        if (unitIdx < this.bootUnits) {
          return this._err(req, STATUS_CODE.DANGER_BLOCKED, `boot unit ${unitIdx} is permanently locked`);
        }
        const isTail = unitIdx >= (this.bootUnits + this.egUnits);
        if (isTail && (flags & ERASE_FLAG_ALLOW_TAIL_DANGER) === 0) {
          return this._err(req, STATUS_CODE.DANGER_BLOCKED, `tail calibration unit ${unitIdx} requires ALLOW_TAIL_DANGER`);
        }
        // NOR flash physical 1 -> 0 semantics, followed by readback verification.
        for (let i = 0; i < data.length; i++) {
          this.nor[off + i] &= data[i];
        }
        for (let i = 0; i < data.length; i++) {
          if (this.nor[off + i] !== data[i]) {
            return this._err(req, STATUS_CODE.VERIFY_FAILED, `readback verify failed at ${hexU32(off + i)}`);
          }
        }
        this.norPrograms += 1;
        const rbCrc = crc32(this.nor.subarray(off, off + data.length));
        const out = new Uint8Array(12);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, off, true);
        odv.setUint32(4, data.length, true);
        odv.setUint32(8, rbCrc, true);
        return this._ok(req, out);
      }

      case OP.NOR_VERIFY_BOOT: {
        const bootSlice = this.nor.subarray(0, this.norBootEnd);
        const tailSlice = this.nor.subarray(this.norEgEnd, this.norSize);
        const out = new Uint8Array(40);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, crc32(bootSlice), true);
        out.set(sha256Sync(bootSlice), 4);
        odv.setUint32(36, crc32(tailSlice), true);
        return this._ok(req, out);
      }

      case OP.NAND_INFO: {
        const out = new Uint8Array(28);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, this.nandReady, true);
        odv.setUint32(4, this.nandBlocks, true);
        odv.setUint32(8, this.logicalPages, true);
        odv.setUint32(12, this.logicalPages, true);
        odv.setBigUint64(16, 42n, true);
        out.set(this.nandLogical.subarray(0, 4), 24);
        return this._ok(req, out);
      }

      case OP.NAND_READ_PHYS: {
        if (p.length !== 4) return this._err(req, STATUS_CODE.BAD_ARG, 'NAND_READ_PHYS expects 4B');
        const physPage = dv.getUint32(0, true);
        if (physPage >= this.nandPhysPages) {
          return this._err(req, STATUS_CODE.BAD_ARG, `phys_page ${physPage} >= ${this.nandPhysPages}`);
        }
        const base = physPage * NAND_PHYS_PAGE_BYTES;
        return this._ok(req, this.nandPhys.subarray(base, base + NAND_PHYS_PAGE_BYTES));
      }

      case OP.NAND_READ_LOGICAL: {
        if (p.length !== 4) return this._err(req, STATUS_CODE.BAD_ARG, 'NAND_READ_LOGICAL expects 4B');
        const lpn = dv.getUint32(0, true);
        if (lpn >= this.logicalPages) {
          return this._err(req, STATUS_CODE.BAD_ARG, `lpn ${lpn} >= ${this.logicalPages}`);
        }
        const base = lpn * NAND_MAIN_BYTES;
        return this._ok(req, this.nandLogical.subarray(base, base + NAND_MAIN_BYTES));
      }

      case OP.MEM_READ: {
        if (p.length !== 12) return this._err(req, STATUS_CODE.BAD_ARG, 'MEM_READ expects 12B');
        const addr = dv.getBigUint64(0, true);
        const len = dv.getUint32(8, true);
        if ((addr & 3n) !== 0n || len < 4 || len > 1024 || (len & 3) !== 0) {
          return this._err(req, STATUS_CODE.BAD_ARG, 'MEM_READ requires 4B alignment and len 4..1024');
        }
        const snorBase = 0x40000000n;
        if (addr >= snorBase && addr + BigInt(len) <= snorBase + BigInt(this.norSize)) {
          const off = Number(addr - snorBase);
          return this._ok(req, this.nor.subarray(off, off + len));
        }
        return this._err(req, STATUS_CODE.FAULT_TRAPPED, `unmapped address 0x${addr.toString(16)}`);
      }

      case OP.CARD_INFO: {
        const out = new Uint8Array(13);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, this.cardReady, true);
        odv.setUint32(4, 2048, true);
        odv.setUint32(8, 65536, true);
        odv.setUint8(12, 1); // FAT32
        return this._ok(req, out);
      }

      case OP.CARD_RUN_RECOVERY: {
        if (!this.cardReady) {
          return this._err(req, STATUS_CODE.MEDIA_NOT_READY, 'card not ready');
        }
        const bootCrc = crc32(this.nor.subarray(0, this.norBootEnd));
        const egSha = sha256Sync(this.nor.subarray(this.norBootEnd, this.norEgEnd));
        const out = new Uint8Array(48);
        const odv = new DataView(out.buffer);
        odv.setUint32(0, STATUS_CODE.OK, true);
        odv.setUint32(4, 0, true);
        odv.setUint32(8, bootCrc, true);
        odv.setUint32(12, bootCrc, true);
        out.set(egSha, 16);
        return this._ok(req, out);
      }

      default:
        return this._err(req, STATUS_CODE.UNSUPPORTED, `unknown opcode 0x${req.opcode.toString(16)}`);
    }
  }
}

// ---------------------------------------------------------------------------
// NKNSClient — Typed RPC + Full Backup / Recovery Workflows
// ---------------------------------------------------------------------------

export class NKNSClient {
  constructor(transport, options = {}) {
    this.transport = transport;
    this.timeoutMs = options.timeoutMs ?? 10000;
    this._seq = 1;
    this._reader = new FrameReader();
    this._frameQueue = [];
    this._lock = Promise.resolve();
    this.deviceInfo = null;
  }

  _serialized(fn) {
    const next = this._lock.then(fn, fn);
    this._lock = next.catch(() => {});
    return next;
  }

  async _readNextFrame(timeoutMs) {
    if (this._frameQueue.length > 0) {
      return this._frameQueue.shift();
    }
    const deadline = Date.now() + timeoutMs;
    while (this._frameQueue.length === 0) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new NKNSError(STATUS_CODE.IO_ERROR, `RPC response timed out after ${timeoutMs} ms`);
      }
      let timer = null;
      let chunk;
      try {
        chunk = await Promise.race([
          this.transport.read(4096),
          new Promise((_, reject) => {
            timer = setTimeout(
              () => reject(new NKNSError(STATUS_CODE.IO_ERROR, `RPC response timed out after ${timeoutMs} ms`)),
              remaining
            );
          }),
        ]);
      } finally {
        if (timer !== null) clearTimeout(timer);
      }
      if (chunk && chunk.length > 0) {
        const parsed = this._reader.push(chunk);
        for (const f of parsed) this._frameQueue.push(f);
      }
    }
    return this._frameQueue.shift();
  }

  call(opcode, payload = null, timeoutMs = this.timeoutMs) {
    return this._serialized(async () => {
      const seq = (this._seq++) >>> 0;
      const wire = encodeFrame({ opcode, seq, flags: 0, payload });
      await this.transport.write(wire);

      while (true) {
        const resp = await this._readNextFrame(timeoutMs);
        if ((resp.flags & FLAG_RESP) === 0) continue;
        if (resp.seq !== seq && resp.seq !== 0) {
          throw new NKNSError(STATUS_CODE.IO_ERROR, `sequence mismatch: expected ${seq}, got ${resp.seq}`);
        }
        if ((resp.flags & FLAG_ERR) !== 0) {
          const { statusCode, detail } = decodeErrorPayload(resp.payload);
          throw new NKNSError(statusCode, detail, { opcode, seq });
        }
        if (resp.opcode !== opcode) {
          throw new NKNSError(STATUS_CODE.IO_ERROR, `opcode mismatch: expected 0x${opcode.toString(16)}, got 0x${resp.opcode.toString(16)}`);
        }
        return resp.payload;
      }
    });
  }

  async hello() {
    const p = await this.call(OP.HELLO);
    if (p.length < 64) {
      throw new NKNSError(STATUS_CODE.IO_ERROR, `HELLO payload too short (${p.length}B)`);
    }
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    const modelDisc = dv.getUint8(0);
    const qualLevel = dv.getUint8(1);
    const tagRaw = p.subarray(32, 64);
    const nulIdx = tagRaw.indexOf(0);
    const buildTag = textDecoder.decode(nulIdx >= 0 ? tagRaw.subarray(0, nulIdx) : tagRaw);
    const modelMeta = MODELS[modelDisc] || null;
    const info = {
      modelDisc,
      modelName: modelMeta ? modelMeta.name : `UNKNOWN(0x${modelDisc.toString(16)})`,
      qualLevel,
      qualLabel: QUAL_LEVEL[qualLevel] || `unknown(${qualLevel})`,
      capsLo: dv.getUint16(2, true),
      capsHi: dv.getUint32(4, true),
      norSize: dv.getUint32(8, true),
      norUnit: dv.getUint32(12, true),
      norBootEnd: dv.getUint32(16, true),
      norEgEnd: dv.getUint32(20, true),
      nandBlocks: dv.getUint32(24, true),
      nandPpb: dv.getUint32(28, true),
      buildTag,
    };
    this.deviceInfo = info;
    return info;
  }

  async status() {
    const p = await this.call(OP.STATUS);
    if (p.length < 24) throw new NKNSError(STATUS_CODE.IO_ERROR, `STATUS payload too short (${p.length}B)`);
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    return {
      lastErr: dv.getUint32(0, true),
      bootCrc32: dv.getUint32(4, true),
      norErases: dv.getUint32(8, true),
      norPrograms: dv.getUint32(12, true),
      cardReady: dv.getUint32(16, true) !== 0,
      nandReady: dv.getUint32(20, true) !== 0,
    };
  }

  async norRead(off, len) {
    const req = new Uint8Array(8);
    const dv = new DataView(req.buffer);
    dv.setUint32(0, off >>> 0, true);
    dv.setUint32(4, len >>> 0, true);
    const p = await this.call(OP.NOR_READ, req);
    if (p.length !== len) {
      throw new NKNSError(STATUS_CODE.IO_ERROR, `NOR_READ short read (${p.length} != ${len})`);
    }
    return p;
  }

  async norHash(off, len) {
    const req = new Uint8Array(8);
    const dv = new DataView(req.buffer);
    dv.setUint32(0, off >>> 0, true);
    dv.setUint32(4, len >>> 0, true);
    const p = await this.call(OP.NOR_HASH, req, Math.max(this.timeoutMs, 60000));
    if (p.length < 36) throw new NKNSError(STATUS_CODE.IO_ERROR, `NOR_HASH payload too short (${p.length}B)`);
    const crc = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(0, true);
    const shaBytes = p.slice(4, 36);
    return { crc32: crc, sha256Bytes: shaBytes, sha256Hex: bytesToHex(shaBytes) };
  }

  async norEraseUnit(unitIdx, liveUnitCrc32, flags = 0) {
    const req = new Uint8Array(12);
    const dv = new DataView(req.buffer);
    dv.setUint32(0, unitIdx >>> 0, true);
    dv.setUint32(4, liveUnitCrc32 >>> 0, true);
    dv.setUint32(8, flags >>> 0, true);
    const p = await this.call(OP.NOR_ERASE_UNIT, req, Math.max(this.timeoutMs, 30000));
    if (p.length < 8) throw new NKNSError(STATUS_CODE.IO_ERROR, 'NOR_ERASE_UNIT short response');
    const rdv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    return { unitIdx: rdv.getUint32(0, true), erasedOk: rdv.getUint32(4, true) === 1 };
  }

  async norProgramPage(off, data, flags = 0) {
    const bytes = asUint8Array(data);
    const req = new Uint8Array(8 + bytes.length);
    const dv = new DataView(req.buffer);
    dv.setUint32(0, off >>> 0, true);
    dv.setUint32(4, flags >>> 0, true);
    req.set(bytes, 8);
    const p = await this.call(OP.NOR_PROGRAM_PAGE, req);
    if (p.length < 12) throw new NKNSError(STATUS_CODE.IO_ERROR, 'NOR_PROGRAM_PAGE short response');
    const rdv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    return {
      off: rdv.getUint32(0, true),
      writtenLen: rdv.getUint32(4, true),
      readbackCrc32: rdv.getUint32(8, true),
    };
  }

  async norVerifyBoot() {
    const p = await this.call(OP.NOR_VERIFY_BOOT, null, Math.max(this.timeoutMs, 60000));
    if (p.length < 40) throw new NKNSError(STATUS_CODE.IO_ERROR, 'NOR_VERIFY_BOOT short response');
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    const bootSha = p.slice(4, 36);
    return {
      bootCrc32: dv.getUint32(0, true),
      bootSha256Bytes: bootSha,
      bootSha256Hex: bytesToHex(bootSha),
      tailCrc32: dv.getUint32(36, true),
    };
  }

  async nandInfo() {
    const p = await this.call(OP.NAND_INFO);
    if (p.length < 28) throw new NKNSError(STATUS_CODE.IO_ERROR, 'NAND_INFO short response');
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    return {
      mounted: dv.getUint32(0, true) !== 0,
      totalBlocks: dv.getUint32(4, true),
      logicalPages: dv.getUint32(8, true),
      mappedPages: dv.getUint32(12, true),
      sbSeq: dv.getBigUint64(16, true),
      nisiMagic: textDecoder.decode(p.subarray(24, 28)),
    };
  }

  async nandReadPhys(physPage) {
    const req = new Uint8Array(4);
    new DataView(req.buffer).setUint32(0, physPage >>> 0, true);
    const p = await this.call(OP.NAND_READ_PHYS, req);
    if (p.length !== NAND_PHYS_PAGE_BYTES) {
      throw new NKNSError(STATUS_CODE.IO_ERROR, `NAND_READ_PHYS short read (${p.length}B)`);
    }
    return {
      raw: p,
      main: p.subarray(0, NAND_MAIN_BYTES),
      oob: p.subarray(NAND_MAIN_BYTES, NAND_PHYS_PAGE_BYTES),
    };
  }

  async nandReadLogical(lpn) {
    const req = new Uint8Array(4);
    new DataView(req.buffer).setUint32(0, lpn >>> 0, true);
    const p = await this.call(OP.NAND_READ_LOGICAL, req);
    if (p.length !== NAND_MAIN_BYTES) {
      throw new NKNSError(STATUS_CODE.IO_ERROR, `NAND_READ_LOGICAL short read (${p.length}B)`);
    }
    return p;
  }

  async memRead(addr, len) {
    const req = new Uint8Array(12);
    const dv = new DataView(req.buffer);
    dv.setBigUint64(0, BigInt(addr), true);
    dv.setUint32(8, len >>> 0, true);
    const p = await this.call(OP.MEM_READ, req);
    if (p.length !== len) throw new NKNSError(STATUS_CODE.IO_ERROR, 'MEM_READ short read');
    return p;
  }

  async cardInfo() {
    const p = await this.call(OP.CARD_INFO);
    if (p.length < 13) throw new NKNSError(STATUS_CODE.IO_ERROR, 'CARD_INFO short response');
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    const fsType = dv.getUint8(12);
    return {
      ready: dv.getUint32(0, true) !== 0,
      partLba: dv.getUint32(4, true),
      partSectors: dv.getUint32(8, true),
      fsType,
      fsTypeName: fsType === 1 ? 'FAT32' : 'none',
    };
  }

  async cardRunRecovery() {
    const p = await this.call(OP.CARD_RUN_RECOVERY, null, Math.max(this.timeoutMs, 120000));
    if (p.length < 48) throw new NKNSError(STATUS_CODE.IO_ERROR, 'CARD_RUN_RECOVERY short response');
    const dv = new DataView(p.buffer, p.byteOffset, p.byteLength);
    return {
      status: dv.getUint32(0, true),
      unitsWritten: dv.getUint32(4, true),
      bootCrcBefore: dv.getUint32(8, true),
      bootCrcAfter: dv.getUint32(12, true),
      egSha256Hex: bytesToHex(p.subarray(16, 48)),
    };
  }

  // -------------------------------------------------------------------------
  // High-Level Backup & Recovery Operations
  // -------------------------------------------------------------------------

  async backupNOR(onProgress = null, options = {}) {
    const info = this.deviceInfo || (await this.hello());
    const startOff = options.startOffset ?? 0;
    const totalBytes = options.length ?? (info.norSize - startOff);
    const signal = options.signal || null;

    const collector = new ChunkCollector();
    const crcHasher = new CRC32Hasher();
    const shaHasher = new SHA256Hasher();
    const t0 = Date.now();
    let done = 0;
    let lastEmit = 0;

    for (let off = startOff; off < startOff + totalBytes; off += NOR_READ_CHUNK) {
      if (signal && signal.aborted) {
        throw new NKNSError(STATUS_CODE.IO_ERROR, 'NOR backup aborted by user');
      }
      const chunkLen = Math.min(NOR_READ_CHUNK, startOff + totalBytes - off);
      const data = await this.norRead(off, chunkLen);
      collector.push(data);
      crcHasher.update(data);
      shaHasher.update(data);
      done += chunkLen;

      const now = Date.now();
      if (onProgress && (done === totalBytes || now - lastEmit >= 80)) {
        lastEmit = now;
        const elapsedMs = Math.max(1, now - t0);
        onProgress({
          phase: 'nor_read',
          doneBytes: done,
          totalBytes,
          percent: (done / totalBytes) * 100,
          bytesPerSec: (done * 1000) / elapsedMs,
          elapsedMs,
        });
      }
    }

    if (onProgress) {
      onProgress({
        phase: 'nor_verify_hash',
        doneBytes: totalBytes,
        totalBytes,
        percent: 100,
        bytesPerSec: (totalBytes * 1000) / Math.max(1, Date.now() - t0),
        elapsedMs: Date.now() - t0,
      });
    }

    const hostCrc = crcHasher.digest();
    const hostShaHex = shaHasher.digestHex();
    const devHash = await this.norHash(startOff, totalBytes);
    const verified = (hostCrc === devHash.crc32) && (hostShaHex === devHash.sha256Hex);
    if (!verified) {
      throw new NKNSError(
        STATUS_CODE.VERIFY_FAILED,
        `NOR_HASH mismatch: host crc=${hexU32(hostCrc)} vs dev crc=${hexU32(devHash.crc32)}`
      );
    }

    const chunks = collector.finish();
    return {
      chunks,
      startOffset: startOff,
      totalBytes,
      crc32: hostCrc,
      sha256Hex: hostShaHex,
      deviceCrc32: devHash.crc32,
      deviceSha256Hex: devHash.sha256Hex,
      verified,
      elapsedMs: Date.now() - t0,
      toUint8Array: () => concatChunks(chunks, totalBytes),
    };
  }

  async backupNANDPhys(startPage = 0, count = null, onProgress = null, options = {}) {
    const info = this.deviceInfo || (await this.hello());
    const maxPages = info.nandBlocks * info.nandPpb;
    const pageCount = count == null ? Math.max(0, maxPages - startPage) : count;
    const totalBytes = pageCount * NAND_PHYS_PAGE_BYTES;
    const signal = options.signal || null;

    const collector = new ChunkCollector();
    const crcHasher = new CRC32Hasher();
    const shaHasher = new SHA256Hasher();
    const t0 = Date.now();
    let lastEmit = 0;

    for (let i = 0; i < pageCount; i++) {
      if (signal && signal.aborted) {
        throw new NKNSError(STATUS_CODE.IO_ERROR, 'Physical NAND backup aborted by user');
      }
      const { raw } = await this.nandReadPhys(startPage + i);
      collector.push(raw);
      crcHasher.update(raw);
      shaHasher.update(raw);

      const donePages = i + 1;
      const doneBytes = donePages * NAND_PHYS_PAGE_BYTES;
      const now = Date.now();
      if (onProgress && (donePages === pageCount || now - lastEmit >= 80)) {
        lastEmit = now;
        const elapsedMs = Math.max(1, now - t0);
        onProgress({
          phase: 'nand_phys',
          donePages,
          totalPages: pageCount,
          doneBytes,
          totalBytes,
          percent: totalBytes > 0 ? (doneBytes / totalBytes) * 100 : 100,
          bytesPerSec: (doneBytes * 1000) / elapsedMs,
          elapsedMs,
        });
      }
    }

    const chunks = collector.finish();
    return {
      chunks,
      startPage,
      pageCount,
      pageSize: NAND_PHYS_PAGE_BYTES,
      totalBytes,
      crc32: crcHasher.digest(),
      sha256Hex: shaHasher.digestHex(),
      elapsedMs: Date.now() - t0,
      toUint8Array: () => concatChunks(chunks, totalBytes),
    };
  }

  async backupNANDLogical(startLPN = 0, count = null, onProgress = null, options = {}) {
    const nInfo = await this.nandInfo();
    if (!nInfo.mounted) {
      throw new NKNSError(STATUS_CODE.MEDIA_NOT_READY, 'ANAND FTL is not mounted on target');
    }
    const pageCount = count == null ? Math.max(0, nInfo.logicalPages - startLPN) : count;
    const totalBytes = pageCount * NAND_MAIN_BYTES;
    const signal = options.signal || null;

    const collector = new ChunkCollector();
    const crcHasher = new CRC32Hasher();
    const shaHasher = new SHA256Hasher();
    const t0 = Date.now();
    let lastEmit = 0;

    for (let i = 0; i < pageCount; i++) {
      if (signal && signal.aborted) {
        throw new NKNSError(STATUS_CODE.IO_ERROR, 'Logical NAND backup aborted by user');
      }
      const page = await this.nandReadLogical(startLPN + i);
      collector.push(page);
      crcHasher.update(page);
      shaHasher.update(page);

      const donePages = i + 1;
      const doneBytes = donePages * NAND_MAIN_BYTES;
      const now = Date.now();
      if (onProgress && (donePages === pageCount || now - lastEmit >= 80)) {
        lastEmit = now;
        const elapsedMs = Math.max(1, now - t0);
        onProgress({
          phase: 'nand_logical',
          donePages,
          totalPages: pageCount,
          doneBytes,
          totalBytes,
          percent: totalBytes > 0 ? (doneBytes / totalBytes) * 100 : 100,
          bytesPerSec: (doneBytes * 1000) / elapsedMs,
          elapsedMs,
        });
      }
    }

    const chunks = collector.finish();
    return {
      chunks,
      startLPN,
      pageCount,
      pageSize: NAND_MAIN_BYTES,
      totalBytes,
      crc32: crcHasher.digest(),
      sha256Hex: shaHasher.digestHex(),
      nisiMagic: nInfo.nisiMagic,
      elapsedMs: Date.now() - t0,
      toUint8Array: () => concatChunks(chunks, totalBytes),
    };
  }

  async backupAll(onProgress = null, options = {}) {
    const info = await this.hello();
    const st = await this.status();
    const boot = await this.norVerifyBoot();
    const nInfo = await this.nandInfo();
    const cInfo = await this.cardInfo();
    const signal = options.signal || null;
    const onArtifact = typeof options.onArtifact === 'function' ? options.onArtifact : null;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const prefix = `${info.modelName.toLowerCase()}_${stamp}`;

    const emitStage = (stage, detail) => {
      if (onProgress) onProgress({ stage, ...detail });
    };

    const norRes = await this.backupNOR((p) => emitStage('nor', p), { signal });
    const norName = `${prefix}_nor_full.bin`;
    if (onArtifact) {
      await onArtifact(norName, norRes.chunks, 'application/octet-stream');
      norRes.chunks = []; // Release mobile RAM before next large dump
    }

    const nandPhysRes = await this.backupNANDPhys(0, null, (p) => emitStage('nand_phys', p), { signal });
    const nandPhysName = `${prefix}_nand_phys.bin`;
    if (onArtifact) {
      await onArtifact(nandPhysName, nandPhysRes.chunks, 'application/octet-stream');
      nandPhysRes.chunks = [];
    }

    let nandLogRes = null;
    let nandLogName = null;
    if (nInfo.mounted && nInfo.logicalPages > 0) {
      nandLogRes = await this.backupNANDLogical(0, null, (p) => emitStage('nand_logical', p), { signal });
      nandLogName = `${prefix}_nand_logical_nisi.bin`;
      if (onArtifact) {
        await onArtifact(nandLogName, nandLogRes.chunks, 'application/octet-stream');
        nandLogRes.chunks = [];
      }
    }

    const manifest = {
      schema: 'nknopen.backup_manifest.v1',
      created_utc: new Date().toISOString(),
      device: {
        model: info.modelName,
        model_disc: info.modelDisc,
        qual_level: info.qualLevel,
        qual_label: info.qualLabel,
        build_tag: info.buildTag,
        nor_size: info.norSize,
        nor_unit: info.norUnit,
        nor_boot_end: info.norBootEnd,
        nor_eg_end: info.norEgEnd,
        nand_blocks: info.nandBlocks,
        nand_ppb: info.nandPpb,
        card_ready: cInfo.ready,
        card_fs: cInfo.fsTypeName,
        nand_mounted: nInfo.mounted,
        nand_logical_pages: nInfo.logicalPages,
        nand_nisi_magic: nInfo.nisiMagic,
        nor_erases_at_backup: st.norErases,
        nor_programs_at_backup: st.norPrograms,
      },
      integrity_anchors: {
        boot_crc32: hexU32(boot.bootCrc32),
        boot_sha256: boot.bootSha256Hex,
        tail_crc32: hexU32(boot.tailCrc32),
      },
      artifacts: [
        {
          kind: 'nor_full',
          filename: norName,
          bytes: norRes.totalBytes,
          crc32: hexU32(norRes.crc32),
          sha256: norRes.sha256Hex,
          verified_against_device_nor_hash: norRes.verified,
        },
        {
          kind: 'nand_phys',
          filename: nandPhysName,
          bytes: nandPhysRes.totalBytes,
          pages: nandPhysRes.pageCount,
          page_size: NAND_PHYS_PAGE_BYTES,
          crc32: hexU32(nandPhysRes.crc32),
          sha256: nandPhysRes.sha256Hex,
        },
        ...(nandLogRes
          ? [
              {
                kind: 'nand_logical_nisi',
                filename: nandLogName,
                bytes: nandLogRes.totalBytes,
                pages: nandLogRes.pageCount,
                page_size: NAND_MAIN_BYTES,
                crc32: hexU32(nandLogRes.crc32),
                sha256: nandLogRes.sha256Hex,
              },
            ]
          : []),
      ],
    };

    const manifestText = JSON.stringify(manifest, null, 2) + '\n';
    const manifestBytes = textEncoder.encode(manifestText);
    const manifestName = `${prefix}_backup_manifest.json`;
    if (onArtifact) {
      await onArtifact(manifestName, [manifestBytes], 'application/json');
    }

    return {
      manifest,
      manifestName,
      manifestBytes,
      nor: norRes,
      nandPhys: nandPhysRes,
      nandLogical: nandLogRes,
    };
  }

  async flashEG(egBytes, onProgress = null, options = {}) {
    const info = await this.hello();
    const egWindow = info.norEgEnd - info.norBootEnd;
    const check = validateEG(egBytes, egWindow);
    if (!check.valid) {
      throw new NKNSError(STATUS_CODE.BAD_IMAGE, check.error);
    }

    const payload = check.payload;
    const expectedShaHex = await sha256Hex(payload);
    const t0 = Date.now();
    const signal = options.signal || null;

    if (onProgress) {
      onProgress({ phase: 'baseline_boot_verify', doneBytes: 0, totalBytes: payload.length, percent: 0 });
    }
    const before = await this.norVerifyBoot();

    const norUnit = info.norUnit;
    const startUnit = Math.floor(info.norBootEnd / norUnit);
    const maxEndUnit = Math.floor(info.norEgEnd / norUnit);
    const unitCount = Math.ceil(payload.length / norUnit);
    if (startUnit * norUnit !== info.norBootEnd || startUnit + unitCount > maxEndUnit) {
      throw new NKNSError(STATUS_CODE.DANGER_BLOCKED, 'EG image overflows writable EG window');
    }

    let bytesDone = 0;
    for (let u = 0; u < unitCount; u++) {
      if (signal && signal.aborted) {
        throw new NKNSError(STATUS_CODE.IO_ERROR, 'EG flash aborted by user');
      }
      const unitIdx = startUnit + u;
      const unitOff = unitIdx * norUnit;
      const payloadStart = u * norUnit;
      const payloadEnd = Math.min(payload.length, payloadStart + norUnit);
      const unitLen = payloadEnd - payloadStart;

      // 1. Query live unit CRC-32 required by NOR_ERASE_UNIT safety contract.
      const liveHash = await this.norHash(unitOff, norUnit);
      await this.norEraseUnit(unitIdx, liveHash.crc32, 0);

      // 2. Program 256B pages sequentially with per-page readback CRC verification.
      const paddedUnitLen = (unitLen + 3) & ~3;
      for (let rel = 0; rel < paddedUnitLen; rel += NOR_PROGRAM_PAGE_MAX) {
        const pageLen = Math.min(NOR_PROGRAM_PAGE_MAX, paddedUnitLen - rel);
        const pageBuf = new Uint8Array(pageLen);
        pageBuf.fill(0xff);
        const copyLen = Math.max(0, Math.min(pageLen, unitLen - rel));
        if (copyLen > 0) {
          pageBuf.set(payload.subarray(payloadStart + rel, payloadStart + rel + copyLen), 0);
        }
        const expectedPageCrc = crc32(pageBuf);
        const progRes = await this.norProgramPage(unitOff + rel, pageBuf, 0);
        if (progRes.writtenLen !== pageLen || progRes.readbackCrc32 !== expectedPageCrc) {
          throw new NKNSError(
            STATUS_CODE.VERIFY_FAILED,
            `page readback CRC mismatch at ${hexU32(unitOff + rel)}`
          );
        }
      }

      bytesDone += unitLen;
      if (onProgress) {
        const elapsedMs = Math.max(1, Date.now() - t0);
        onProgress({
          phase: 'flashing_units',
          unitCurrent: u + 1,
          unitTotal: unitCount,
          unitIdx,
          doneBytes: bytesDone,
          totalBytes: payload.length,
          percent: (bytesDone / payload.length) * 100,
          bytesPerSec: (bytesDone * 1000) / elapsedMs,
          elapsedMs,
        });
      }
    }

    // 3. Full written EG SHA-256 verification.
    if (onProgress) {
      onProgress({ phase: 'verify_eg_hash', doneBytes: payload.length, totalBytes: payload.length, percent: 100 });
    }
    const postEgHash = await this.norHash(info.norBootEnd, payload.length);
    if (postEgHash.sha256Hex !== expectedShaHex) {
      throw new NKNSError(
        STATUS_CODE.VERIFY_FAILED,
        `post-flash EG SHA-256 mismatch: expected ${expectedShaHex}, got ${postEgHash.sha256Hex}`
      );
    }

    // 4. Mandatory post-write boot + calibration tail invariant verification.
    if (onProgress) {
      onProgress({ phase: 'verify_boot_tail', doneBytes: payload.length, totalBytes: payload.length, percent: 100 });
    }
    const after = await this.norVerifyBoot();
    if (
      after.bootCrc32 !== before.bootCrc32 ||
      after.bootSha256Hex !== before.bootSha256Hex ||
      after.tailCrc32 !== before.tailCrc32
    ) {
      throw new NKNSError(
        STATUS_CODE.VERIFY_FAILED,
        `CRITICAL: BootFW or Calibration Tail changed (boot ${hexU32(before.bootCrc32)}->${hexU32(after.bootCrc32)}, tail ${hexU32(before.tailCrc32)}->${hexU32(after.tailCrc32)})`
      );
    }

    return {
      modelName: info.modelName,
      unitsWritten: unitCount,
      startUnit,
      endUnit: startUnit + unitCount - 1,
      payloadBytes: payload.length,
      trailerStripped: check.trailerStripped,
      egSha256Hex: expectedShaHex,
      bootCrcBefore: before.bootCrc32,
      bootCrcAfter: after.bootCrc32,
      tailCrcBefore: before.tailCrc32,
      tailCrcAfter: after.tailCrc32,
      verified: true,
      elapsedMs: Date.now() - t0,
    };
  }
}
