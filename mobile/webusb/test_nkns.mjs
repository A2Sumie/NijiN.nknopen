#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Automated end-to-end verification suite for mobile/webusb/nkns.js.

import assert from 'node:assert/strict';
import {
  OP,
  FLAG_RESP,
  STATUS_CODE,
  ERASE_FLAG_ALLOW_TAIL_DANGER,
  NAND_PHYS_PAGE_BYTES,
  NAND_MAIN_BYTES,
  NKNSError,
  CRC32Hasher,
  crc32,
  crc16Xmodem,
  SHA256Hasher,
  sha256Hex,
  encodeFrame,
  decodeFrame,
  FrameReader,
  validateEG,
  validateLI,
  validateMLStubManifest,
  validateNKNExt,
  generateNknrecManifest,
  MockNKNSDevice,
  NKNSClient,
} from './nkns.js';

const enc = new TextEncoder();
const dec = new TextDecoder();
let passed = 0;

async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`  PASS  ${name}`);
}

function makeValidEG(payloadLen, withCrc16 = false) {
  const body = new Uint8Array(payloadLen);
  const dv = new DataView(body.buffer);
  dv.setUint32(0, 0x14000020, true); // Valid AArch64 B +0x80 (op0 = 0xA)
  for (let i = 4; i + 4 <= payloadLen; i += 4) {
    dv.setUint32(i, (0x910003ff ^ ((i * 2246822519) >>> 0)) >>> 0, true);
  }
  for (let i = payloadLen & ~3; i < payloadLen; i++) {
    body[i] = (i * 19 + 7) & 0xff;
  }
  if (!withCrc16) return body;
  const sum = crc16Xmodem(body);
  const out = new Uint8Array(payloadLen + 2);
  out.set(body, 0);
  out[payloadLen] = (sum >>> 8) & 0xff;
  out[payloadLen + 1] = sum & 0xff;
  return out;
}

console.log('nkns.js verification suite');

await test('IEEE CRC-32 & streaming CRC32Hasher match standard vector', () => {
  const vec = enc.encode('123456789');
  assert.equal(crc32(vec), 0xcbf43926);
  const h = new CRC32Hasher();
  h.update(vec.subarray(0, 3));
  h.update(vec.subarray(3, 7));
  h.update(vec.subarray(7));
  assert.equal(h.digest(), 0xcbf43926);
  assert.equal(h.hex(), 'cbf43926');
});

await test('CRC-16-XMODEM matches standard vector', () => {
  assert.equal(crc16Xmodem(enc.encode('123456789')), 0x31c3);
});

await test('SHA-256 pure-JS streaming matches NIST vectors and WebCrypto', async () => {
  assert.equal(
    new SHA256Hasher().digestHex(),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  );
  assert.equal(
    new SHA256Hasher().update(enc.encode('abc')).digestHex(),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
  const multi = new Uint8Array(1000);
  for (let i = 0; i < multi.length; i++) multi[i] = (i * 37) & 0xff;
  const h = new SHA256Hasher();
  for (let off = 0; off < multi.length; off += 17) {
    h.update(multi.subarray(off, Math.min(multi.length, off + 17)));
  }
  const pureHex = h.digestHex();
  const webHex = await sha256Hex(multi);
  assert.equal(pureHex, webHex);
});

await test('NKNS v1 encodeFrame / decodeFrame wire layout and CRC corruption rejection', () => {
  const payload = new Uint8Array([1, 2, 3, 4, 5]);
  const wire = encodeFrame({ opcode: OP.NOR_READ, seq: 0x11223344, flags: FLAG_RESP, payload });
  assert.equal(wire.length, 16 + payload.length + 4);
  assert.equal(dec.decode(wire.subarray(0, 4)), 'NKNS');
  assert.equal(wire[4], 0x01);

  const parsed = decodeFrame(wire);
  assert.equal(parsed.opcode, OP.NOR_READ);
  assert.equal(parsed.seq, 0x11223344);
  assert.equal(parsed.flags, FLAG_RESP);
  assert.deepEqual(parsed.payload, payload);

  const corrupted = wire.slice();
  corrupted[17] ^= 0x01;
  assert.throws(
    () => decodeFrame(corrupted),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.CRC_MISMATCH
  );
});

await test('FrameReader handles UART noise, 1-byte splits, coalesced frames, and CRC errors', () => {
  const reader = new FrameReader();
  const f1 = encodeFrame({ opcode: OP.HELLO, seq: 1, flags: 0, payload: new Uint8Array([0xaa]) });
  const f2 = encodeFrame({ opcode: OP.STATUS, seq: 2, flags: FLAG_RESP, payload: new Uint8Array([0xbb, 0xcc]) });
  const noise = enc.encode('nknboot EL3 UART ready\r\n');
  const combined = new Uint8Array(noise.length + f1.length + f2.length);
  combined.set(noise, 0);
  combined.set(f1, noise.length);
  combined.set(f2, noise.length + f1.length);

  const out = [];
  for (let i = 0; i < combined.length; i += 3) {
    out.push(...reader.push(combined.subarray(i, Math.min(combined.length, i + 3))));
  }
  assert.equal(out.length, 2);
  assert.equal(out[0].opcode, OP.HELLO);
  assert.equal(out[1].opcode, OP.STATUS);
  assert.equal(reader.droppedNoiseBytes, noise.length);

  const bad = encodeFrame({ opcode: OP.STATUS, seq: 3, flags: FLAG_RESP, payload: new Uint8Array([9, 9]) });
  bad[bad.length - 1] ^= 0x80;
  assert.throws(
    () => reader.push(bad),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.CRC_MISMATCH
  );
});

await test('validateEG and validateLI enforce clean-room firmware validation contract', () => {
  assert.equal(validateEG(new Uint8Array(0)).valid, false);

  const nisi = new Uint8Array(2048);
  nisi.set(enc.encode('NISI'), 0);
  assert.equal(validateEG(nisi).valid, false);
  assert.equal(validateLI(nisi).valid, true);

  const encrypted = makeValidEG(1024, false);
  encrypted.fill(0x20, 0x260, 0x280);
  assert.equal(validateEG(encrypted).valid, false);

  const badOp0 = new Uint8Array(64);
  new DataView(badOp0.buffer).setUint32(0, 0x06000000, true); // op0 = 3 (unallocated)
  assert.equal(validateEG(badOp0).valid, false);

  const validWithTrailer = makeValidEG(4096, true);
  const res = validateEG(validWithTrailer, 0x10000);
  assert.equal(res.valid, true);
  assert.equal(res.trailerStripped, true);
  assert.equal(res.payloadLength, 4096);

  assert.equal(validateEG(validWithTrailer, 2048).valid, false);
});

await test('MockNKNSDevice + NKNSClient HELLO, STATUS, NOR_HASH, MEM_READ, CARD_INFO', async () => {
  const mock = new MockNKNSDevice();
  mock.splitResponseAtByte = 7; // Exercise USB bulk packet fragmentation
  await mock.connect();
  const client = new NKNSClient(mock);

  const info = await client.hello();
  assert.equal(info.modelDisc, 0x02);
  assert.equal(info.modelName, 'Z8');
  assert.equal(info.qualLevel, 0);
  assert.equal(info.qualLabel, 'sim');
  assert.equal(info.norBootEnd, 0x160000);
  assert.equal(info.norUnit, 0x10000);

  const st = await client.status();
  assert.equal(st.cardReady, true);
  assert.equal(st.nandReady, true);

  const nh = await client.norHash(0, info.norSize);
  assert.equal(nh.crc32, crc32(mock.nor));
  assert.equal(nh.sha256Hex, await sha256Hex(mock.nor));

  const mem = await client.memRead(0x40000000n, 64);
  assert.deepEqual(mem, mock.nor.subarray(0, 64));

  await assert.rejects(
    () => client.memRead(0xdeadbeef0000n, 16),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.FAULT_TRAPPED
  );

  const ci = await client.cardInfo();
  assert.equal(ci.ready, true);
  assert.equal(ci.fsTypeName, 'FAT32');

  const cr = await client.cardRunRecovery();
  assert.equal(cr.status, STATUS_CODE.OK);
  assert.equal(cr.bootCrcBefore, cr.bootCrcAfter);

  // Inject wire CRC corruption on next response and verify client rejects it.
  mock.corruptNextResponseByte = true;
  await assert.rejects(
    () => client.status(),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.CRC_MISMATCH
  );

  await mock.close();
});

await test('backupNOR, backupNANDPhys, backupNANDLogical, and backupAll match device byte-for-byte', async () => {
  const mock = new MockNKNSDevice();
  await mock.connect();
  const client = new NKNSClient(mock);

  let norTicks = 0;
  const norRes = await client.backupNOR(() => { norTicks += 1; });
  assert.equal(norRes.verified, true);
  assert.equal(norRes.totalBytes, mock.nor.length);
  assert.ok(norTicks > 0);
  assert.deepEqual(norRes.toUint8Array(), mock.nor);

  const physRes = await client.backupNANDPhys(0, null);
  assert.equal(physRes.pageSize, NAND_PHYS_PAGE_BYTES);
  assert.equal(physRes.totalBytes, mock.nandPhys.length);
  const physBytes = physRes.toUint8Array();
  assert.deepEqual(physBytes, mock.nandPhys);
  assert.equal(dec.decode(physBytes.subarray(0, 32)), '.__ANAND_DEVICE_DRIVER_SIG_TJ__.');
  assert.equal(physBytes[NAND_MAIN_BYTES], 0xff);
  assert.equal(physBytes[NAND_MAIN_BYTES + 1], 0x08);

  const logRes = await client.backupNANDLogical(0, null);
  assert.equal(logRes.pageSize, NAND_MAIN_BYTES);
  assert.equal(logRes.totalBytes, mock.nandLogical.length);
  const logBytes = logRes.toUint8Array();
  assert.deepEqual(logBytes, mock.nandLogical);
  assert.equal(dec.decode(logBytes.subarray(0, 4)), 'NISI');

  const downloaded = [];
  const allRes = await client.backupAll(null, {
    onArtifact: async (filename, chunks) => {
      const size = chunks.reduce((s, c) => s + c.byteLength, 0);
      downloaded.push({ filename, size });
    },
  });
  assert.equal(downloaded.length, 4);
  assert.equal(allRes.manifest.schema, 'nknopen.backup_manifest.v1');
  assert.equal(allRes.manifest.artifacts.length, 3);
  assert.equal(allRes.manifest.artifacts[0].verified_against_device_nor_hash, true);

  await mock.close();
});

await test('Danger-unit refusal blocks BootFW units, unflagged tail units, and stale CRC erases', async () => {
  const mock = new MockNKNSDevice();
  await mock.connect();
  const client = new NKNSClient(mock);
  const info = await client.hello();

  // Boot unit 0 and unit 21 MUST ALWAYS be refused, even with ALLOW_TAIL_DANGER.
  const boot0Hash = await client.norHash(0, info.norUnit);
  await assert.rejects(
    () => client.norEraseUnit(0, boot0Hash.crc32, ERASE_FLAG_ALLOW_TAIL_DANGER),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.DANGER_BLOCKED
  );
  const boot21Hash = await client.norHash(21 * info.norUnit, info.norUnit);
  await assert.rejects(
    () => client.norEraseUnit(21, boot21Hash.crc32, ERASE_FLAG_ALLOW_TAIL_DANGER),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.DANGER_BLOCKED
  );

  // Tail unit without ALLOW_TAIL_DANGER MUST be refused.
  const tailUnit = mock.bootUnits + mock.egUnits;
  const tailHash = await client.norHash(tailUnit * info.norUnit, info.norUnit);
  await assert.rejects(
    () => client.norEraseUnit(tailUnit, tailHash.crc32, 0),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.DANGER_BLOCKED
  );

  // EG unit with stale/wrong live_unit_crc32 MUST be refused with CRC_MISMATCH.
  await assert.rejects(
    () => client.norEraseUnit(mock.bootUnits, 0xdeadbeef, 0),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.CRC_MISMATCH
  );

  // Programming boot unit MUST be refused with DANGER_BLOCKED.
  await assert.rejects(
    () => client.norProgramPage(0, new Uint8Array(16), 0),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.DANGER_BLOCKED
  );

  // Programming 0xFF bits over non-erased 0-bits in EG MUST fail readback verification.
  await assert.rejects(
    () => client.norProgramPage(info.norBootEnd, new Uint8Array(16).fill(0xff), 0),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.VERIFY_FAILED
  );

  await mock.close();
});

await test('flashEG strips CRC-16 trailer, flashes 0x160000+, and preserves BootFW + Tail byte-for-byte', async () => {
  const mock = new MockNKNSDevice();
  await mock.connect();
  const client = new NKNSClient(mock);

  const bootBefore = mock.nor.slice(0, mock.norBootEnd);
  const tailBefore = mock.nor.slice(mock.norEgEnd, mock.norSize);

  // Non-unit-aligned payload (140,000 bytes -> spans 3 units: 22, 23, 24) + 2B CRC-16-XMODEM trailer.
  const payloadLen = 140000;
  const egWithTrailer = makeValidEG(payloadLen, true);
  const expectedPayload = egWithTrailer.subarray(0, payloadLen);

  const phases = new Set();
  const res = await client.flashEG(egWithTrailer, (p) => phases.add(p.phase));
  assert.equal(res.verified, true);
  assert.equal(res.trailerStripped, true);
  assert.equal(res.unitsWritten, 3);
  assert.equal(res.startUnit, 22);
  assert.equal(res.endUnit, 24);
  assert.equal(res.bootCrcBefore, res.bootCrcAfter);
  assert.equal(res.tailCrcBefore, res.tailCrcAfter);
  assert.ok(phases.has('baseline_boot_verify'));
  assert.ok(phases.has('flashing_units'));
  assert.ok(phases.has('verify_eg_hash'));
  assert.ok(phases.has('verify_boot_tail'));

  // Byte-exact verification of flashed EG and untouched BootFW + Calibration Tail.
  assert.deepEqual(mock.nor.subarray(mock.norBootEnd, mock.norBootEnd + payloadLen), expectedPayload);
  assert.deepEqual(mock.nor.subarray(0, mock.norBootEnd), bootBefore);
  assert.deepEqual(mock.nor.subarray(mock.norEgEnd, mock.norSize), tailBefore);

  await mock.close();
});

await test('generateNknrecManifest produces spec-compliant NKNREC.TXT and rejects bad inputs', async () => {
  const egWithTrailer = makeValidEG(8192, true);
  const cleanPayload = egWithTrailer.subarray(0, 8192);
  const expectedSha = await sha256Hex(cleanPayload);

  const pack = await generateNknrecManifest({
    model: 'Z8',
    imageName: 'EG_STOCK.BIN',
    egBytes: egWithTrailer,
  });
  assert.equal(pack.sha256Hex, expectedSha);
  assert.deepEqual(pack.imageBytes, cleanPayload);
  assert.equal(
    pack.manifestText,
    `NKNREC=1\nMODEL=Z8\nACTION=FLASH_EG\nIMAGE=EG_STOCK.BIN\nSHA256=${expectedSha}\n`
  );
  assert.ok(pack.manifestBytes.length <= 1024);

  await assert.rejects(
    () => generateNknrecManifest({ model: 'INVALID', imageName: 'EG_STOCK.BIN', egBytes: egWithTrailer }),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.BAD_ARG
  );
  await assert.rejects(
    () => generateNknrecManifest({ model: 'Z8', imageName: 'too-long-name.bin', egBytes: egWithTrailer }),
    (err) => err instanceof NKNSError && err.code === STATUS_CODE.BAD_ARG
  );
});

await test('validateMLStubManifest & validateNKNExt verify real-format Z8 v3.12 Wave-4 artifacts', () => {
  const stub = new Uint8Array(64);
  new DataView(stub.buffer).setUint32(0, 0xd503201f, true);
  const stubCrc = crc32(stub);
  const manifest = [
    'NKNSTUB=1',
    'MODEL=Z8',
    'FW_VER=Ver.03.12.00',
    'STUB_FILE=ML_STUB.BIN',
    `STUB_SIZE=${stub.length}`,
    `STUB_CRC32=0x${stubCrc.toString(16).padStart(8, '0')}`,
    'CAVE_OFF=0x00196000',
    'CANARY_OFF=0x001C0000',
    'HOOK_OFF=0x00D6AFB8',
    'HOOK_STOCK=0x97D06B72',
    'HOOK_PATCH=0x97D0AC12',
    'GUARD_PREV=0x941066CC',
    'GUARD_NEXT=0xA9417BF3',
    '',
  ].join('\n');
  const mOk = validateMLStubManifest(manifest, stub);
  assert.equal(mOk.valid, true);
  assert.equal(mOk.stubMatched, true);
  assert.equal(validateMLStubManifest(manifest, new Uint8Array(64)).valid, false);
  assert.equal(validateMLStubManifest(manifest.replace('MODEL=Z8', 'MODEL=Z9')).valid, false);

  // Build synthetic 128B NKNX header + 16B payload for SUBJEYE ("SEYE")
  const payload = new Uint8Array(16).fill(0x5a);
  const nkx = new Uint8Array(128 + payload.length);
  const dv = new DataView(nkx.buffer);
  dv.setUint32(0x00, 0x584e4b4e, true); // NKNX
  dv.setUint16(0x04, 1, true);
  dv.setUint16(0x06, 128, true);
  nkx.set(enc.encode('SEYE'), 0x08);
  dv.setUint32(0x0c, 3, true); // npu_pipeline
  dv.setUint32(0x2c, payload.length, true);
  dv.setUint32(0x30, crc32(payload), true);
  nkx.set(enc.encode('Universal Subject Eye AF'), 0x38);
  nkx.set(enc.encode('SEYE'), 0x54);
  nkx.set(enc.encode('1.0.0'), 0x5c);
  dv.setUint32(0x7c, crc32(nkx.subarray(0, 0x7c)), true);
  nkx.set(payload, 128);

  const extOk = validateNKNExt(nkx);
  assert.equal(extOk.valid, true);
  assert.equal(extOk.extIdAscii, 'SEYE');
  assert.equal(extOk.isSubjEye, true);
  assert.equal(extOk.versionStr, '1.0.0');

  const badNkx = nkx.slice();
  badNkx[128] ^= 0xff;
  assert.equal(validateNKNExt(badNkx).valid, false);
});

console.log(`\nALL ${passed} TESTS PASSED`);
