// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 nknopen contributors. Independent project, not affiliated with Nikon.
//
// app.js — Mobile-first WebUSB UI controller for nknopen SAPP backup & recovery.
// Native English by default; loads external flat-JSON locales/<lang>.json catalogs.

import {
  MODELS,
  NKNSClient,
  WebUSBCDCTransport,
  MockNKNSDevice,
  validateEG,
  validateMLStubManifest,
  validateNKNExt,
  crc32,
  crc16Xmodem,
  sha256Hex,
  generateNknrecManifest,
  hexU32,
  NAND_PHYS_PAGE_BYTES,
  NAND_MAIN_BYTES,
} from './nkns.js';

const $ = (id) => document.getElementById(id);

const DEFAULT_LOCALE = 'en';

const state = {
  lang: DEFAULT_LOCALE,
  baseCatalog: {},
  catalog: {},
  transport: null,
  client: null,
  deviceInfo: null,
  busy: false,
  abortCtrl: null,
  logs: [],
  flashFile: null,
  flashBytes: null,
  flashValidation: null,
  cardPack: null,
};

// ---------------------------------------------------------------------------
// Localization (Flat UTF-8 JSON Loader: ./locales/<lang>.json)
// ---------------------------------------------------------------------------

function normalizeLang(raw) {
  if (!raw) return DEFAULT_LOCALE;
  const s = String(raw).trim().replace(/_/g, '-');
  const low = s.toLowerCase();
  if (low === 'en' || low === 'en-us' || low === 'en-gb') return 'en';
  if (low === 'zh' || low === 'zh-cn' || low === 'zh-hans') return 'zh-CN';
  if (s.includes('/') || s.includes('\\') || s.includes('..')) return DEFAULT_LOCALE;
  return s;
}

async function fetchLocaleJSON(code) {
  const urls = [`./locales/${code}.json`, `../../locales/${code}.json`];
  for (const url of urls) {
    try {
      const resp = await fetch(url, { cache: 'no-cache' });
      if (!resp.ok) continue;
      const parsed = await resp.json();
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      /* try next fallback URL */
    }
  }
  return null;
}

function t(key, vars) {
  let out = state.catalog[key];
  if (typeof out !== 'string') out = state.baseCatalog[key];
  if (typeof out !== 'string') out = key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      out = out.replaceAll(`{${k}}`, String(v));
    }
  }
  return out;
}

function applyTranslations() {
  document.documentElement.lang = state.lang;
  for (const el of document.querySelectorAll('[data-i18n]')) {
    const key = el.getAttribute('data-i18n');
    const translated = t(key);
    if (translated !== key) {
      el.textContent = translated;
    }
  }
  const theme = document.documentElement.dataset.theme || 'dark';
  $('theme-label').textContent = theme === 'dark' ? t('mobile.theme.light') : t('mobile.theme.dark');
  $('theme-toggle').setAttribute('aria-label', t('mobile.theme.toggle_aria'));
  $('lang-select').setAttribute('aria-label', t('mobile.lang.label'));
  updateEnvNotice();
  if (!state.deviceInfo) {
    setQualBadge(null);
  }
  if (state.cardPack) {
    $('btn-card-dl-image').textContent = t('mobile.cardpack.btn_dl_image_fmt', { name: state.cardPack.imageFilename });
  }
}

async function setLanguage(code, persist = true) {
  const norm = normalizeLang(code);
  if (Object.keys(state.baseCatalog).length === 0) {
    const enData = await fetchLocaleJSON('en');
    if (enData) state.baseCatalog = enData;
  }
  let merged = { ...state.baseCatalog };
  if (norm !== 'en') {
    const targetData = await fetchLocaleJSON(norm);
    if (targetData) {
      merged = { ...merged, ...targetData };
      state.lang = norm;
    } else {
      state.lang = 'en';
    }
  } else {
    state.lang = 'en';
  }
  state.catalog = merged;

  const sel = $('lang-select');
  if (sel) {
    if (!Array.from(sel.options).some((o) => o.value === state.lang)) {
      const opt = document.createElement('option');
      opt.value = state.lang;
      opt.textContent = merged['meta.native_name'] || state.lang;
      sel.appendChild(opt);
    }
    sel.value = state.lang;
  }
  if (persist) {
    try { localStorage.setItem('nknopen-lang', state.lang); } catch { /* ignore */ }
  }
  applyTranslations();
}

async function initLocale() {
  const params = new URLSearchParams(window.location.search);
  const queryLang = params.get('lang');
  let savedLang = null;
  try { savedLang = localStorage.getItem('nknopen-lang'); } catch { /* ignore */ }
  const initial = queryLang || savedLang || DEFAULT_LOCALE;
  await setLanguage(initial, false);

  $('lang-select').addEventListener('change', (ev) => {
    setLanguage(ev.target.value, true);
  });
}

// ---------------------------------------------------------------------------
// Formatting & Download Helpers
// ---------------------------------------------------------------------------

function fmtBytes(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n} B`;
}

function fmtSpeed(bps) {
  if (!Number.isFinite(bps) || bps <= 0) return '0.00 MB/s';
  if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
  return `${(bps / 1024).toFixed(1)} KB/s`;
}

function fmtElapsed(ms) {
  const sec = ms / 1000;
  const mins = Math.floor(sec / 60);
  const rem = (sec - mins * 60).toFixed(1).padStart(4, '0');
  return `${String(mins).padStart(2, '0')}:${rem}`;
}

function nowStamp() {
  const d = new Date();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

function appendLog(level, msg) {
  const line = `[${nowStamp()}] [${level}] ${msg}`;
  state.logs.push(line);
  if (state.logs.length > 2000) state.logs.shift();
  const out = $('log-output');
  out.textContent = state.logs.join('\n');
  out.scrollTop = out.scrollHeight;
  $('log-count').textContent = String(state.logs.length);
}

async function triggerDownload(filename, parts, mimeType = 'application/octet-stream') {
  const blob = new Blob(parts, { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 15000);
  await new Promise((r) => setTimeout(r, 350));
}

function buildDemoEGBytes(sizeBytes = 128 * 1024, withCrc16Trailer = true) {
  const body = new Uint8Array(sizeBytes);
  const dv = new DataView(body.buffer);
  dv.setUint32(0, 0x14000010, true); // Valid AArch64 B +0x40 (op0 = 0xA)
  for (let i = 4; i < sizeBytes; i += 4) {
    dv.setUint32(i, (0xd503201f ^ ((i * 1103515245) >>> 0)) >>> 0, true);
  }
  const tag = new TextEncoder().encode('NKNOPEN-DEMO-EG-IMAGE');
  body.set(tag, 0x40);
  if (!withCrc16Trailer) return body;
  const crc = crc16Xmodem(body);
  const full = new Uint8Array(sizeBytes + 2);
  full.set(body, 0);
  full[sizeBytes] = (crc >>> 8) & 0xff;
  full[sizeBytes + 1] = crc & 0xff;
  return full;
}

// ---------------------------------------------------------------------------
// Theme, Tabs & Reference Table
// ---------------------------------------------------------------------------

function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem('nknopen-theme'); } catch { /* ignore */ }
  const preferred = saved || (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  applyTheme(preferred);

  $('theme-toggle').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    try { localStorage.setItem('nknopen-theme', next); } catch { /* ignore */ }
  });
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  $('theme-label').textContent = theme === 'dark' ? t('mobile.theme.light') : t('mobile.theme.dark');
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', theme === 'dark' ? '#111315' : '#ffffff');
}

function initTabs() {
  const tabs = Array.from(document.querySelectorAll('.tab[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('.panel[role="tabpanel"]'));

  function activate(key) {
    for (const tEl of tabs) {
      const active = tEl.dataset.tab === key;
      tEl.classList.toggle('is-active', active);
      tEl.setAttribute('aria-selected', String(active));
    }
    for (const p of panels) {
      p.hidden = p.id !== `panel-${key}`;
    }
  }

  for (const tEl of tabs) {
    tEl.addEventListener('click', () => activate(tEl.dataset.tab));
  }
}

function renderChordTable() {
  const tbody = $('chord-table-body');
  tbody.textContent = '';
  const order = [0x02, 0x01, 0x04, 0x03, 0x07, 0x05, 0x06];
  for (const disc of order) {
    const m = MODELS[disc];
    if (!m) continue;
    const tr = document.createElement('tr');
    const cells = [
      { text: `${m.name}`, cls: 'value-strong' },
      { text: m.cardSlot, cls: '' },
      { text: m.entryChord, cls: '' },
      { text: `${m.norUnit / 1024} KiB`, cls: 'num' },
      { text: `${hexU32(m.norBootEnd)}..${hexU32(m.norEgEnd - 1)}`, cls: 'mono' },
    ];
    for (const c of cells) {
      const td = document.createElement('td');
      td.textContent = c.text;
      if (c.cls) td.className = c.cls;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

function updateEnvNotice() {
  const notice = $('webusb-env-notice');
  if (!WebUSBCDCTransport.isSupported()) {
    notice.hidden = false;
    notice.textContent = !window.isSecureContext
      ? t('mobile.connect.env_insecure')
      : t('mobile.connect.env_unsupported');
    $('btn-connect-usb').disabled = true;
  } else {
    notice.hidden = true;
  }
}

function detectEnvironment() {
  const subtleOk = Boolean(globalThis.crypto && globalThis.crypto.subtle);
  $('crypto-mode-note').textContent = subtleOk
    ? 'SHA-256: WebCrypto + Streaming JS'
    : 'SHA-256: Pure-JS Fallback';

  updateEnvNotice();

  if ('serviceWorker' in navigator && location.protocol.startsWith('http')) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Connection & Status Sync
// ---------------------------------------------------------------------------

function setQualBadge(level) {
  const el = $('qual-badge');
  el.className = 'badge';
  if (level === 0) {
    el.classList.add('badge-sim');
    el.textContent = t('mobile.status.sim');
  } else if (level === 1) {
    el.classList.add('badge-qemu');
    el.textContent = t('mobile.status.qemu');
  } else if (level === 2) {
    el.classList.add('badge-hw');
    el.textContent = t('mobile.status.hw');
  } else {
    el.classList.add('badge-offline');
    el.textContent = t('mobile.status.offline');
  }
}

function updateControls() {
  const connected = Boolean(state.client && state.transport && state.transport.isOpen);
  const busy = state.busy;

  $('btn-connect-usb').disabled = busy || connected || !WebUSBCDCTransport.isSupported();
  $('btn-connect-mock').disabled = busy || connected;
  $('btn-refresh').disabled = busy || !connected;
  $('btn-disconnect').disabled = busy || !connected;

  $('btn-backup-all').disabled = busy || !connected;
  $('btn-backup-nor').disabled = busy || !connected;
  $('btn-backup-nand-phys').disabled = busy || !connected;
  $('btn-backup-nand-log').disabled = busy || !connected;
  $('btn-backup-abort').disabled = !busy;

  $('btn-flash-abort').disabled = !busy;
  updateFlashGateButton();
}

function clearDeviceStats() {
  setQualBadge(null);
  $('conn-transport-tag').textContent = t('mobile.status.idle');
  $('stat-model').textContent = '--';
  $('stat-build').textContent = 'build_tag: --';
  $('stat-boot-crc').textContent = '--';
  $('stat-tail-crc').textContent = '--';
  $('stat-nor-geom').textContent = '--';
  $('stat-eg-window').textContent = '--';
  $('stat-nand-geom').textContent = '--';
  $('stat-media-state').textContent = '--';
  $('stat-counters').textContent = '--';
  $('stat-boot-sha').textContent = '--';
}

async function refreshDeviceState() {
  if (!state.client) return;
  const info = await state.client.hello();
  const st = await state.client.status();
  const boot = await state.client.norVerifyBoot();
  const nInfo = await state.client.nandInfo();
  const cInfo = await state.client.cardInfo();
  state.deviceInfo = info;

  setQualBadge(info.qualLevel);
  $('conn-transport-tag').textContent = state.transport.label;
  $('stat-model').textContent = `${info.modelName} (0x${info.modelDisc.toString(16).padStart(2, '0')}) · ${info.qualLabel.toUpperCase()}`;
  $('stat-build').textContent = `build_tag: ${info.buildTag || '(empty)'}`;
  $('stat-boot-crc').textContent = hexU32(boot.bootCrc32);
  $('stat-tail-crc').textContent = hexU32(boot.tailCrc32);
  $('stat-nor-geom').textContent = `${fmtBytes(info.norSize)} / ${info.norUnit / 1024} KiB (${info.norSize / info.norUnit} units)`;
  $('stat-eg-window').textContent = `${hexU32(info.norBootEnd)}..${hexU32(info.norEgEnd - 1)} (${fmtBytes(info.norEgEnd - info.norBootEnd)})`;
  $('stat-nand-geom').textContent = `${info.nandBlocks} blk x ${info.nandPpb} ppb (${info.nandBlocks * info.nandPpb} phys / ${nInfo.logicalPages} logical)`;
  $('stat-media-state').textContent = `Card: ${cInfo.ready ? cInfo.fsTypeName : 'NO'} | NAND: ${nInfo.mounted ? `MOUNTED (${nInfo.nisiMagic})` : 'UNMOUNTED'}`;
  $('stat-counters').textContent = `erases=${st.norErases}, programs=${st.norPrograms}, last_err=${st.lastErr}`;
  $('stat-boot-sha').textContent = boot.bootSha256Hex;

  appendLog('INFO', `HELLO ${info.modelName} qual=${info.qualLabel} NOR=${fmtBytes(info.norSize)} BootCRC=${hexU32(boot.bootCrc32)} TailCRC=${hexU32(boot.tailCrc32)}`);
  if (state.flashBytes) {
    await revalidateFlashEG();
  }
}

async function connectTransport(transport, kindLabel) {
  if (state.busy) return;
  try {
    appendLog('INFO', `Opening transport: ${kindLabel}`);
    await transport.connect();
    state.transport = transport;
    state.client = new NKNSClient(transport);
    await refreshDeviceState();
  } catch (err) {
    appendLog('ERROR', `Connect failed: ${err.message}`);
    try { await transport.close(); } catch { /* ignore */ }
    state.transport = null;
    state.client = null;
    state.deviceInfo = null;
    clearDeviceStats();
  } finally {
    updateControls();
  }
}

async function disconnectTransport() {
  if (state.busy) return;
  if (state.transport) {
    try { await state.transport.close(); } catch { /* ignore */ }
  }
  state.transport = null;
  state.client = null;
  state.deviceInfo = null;
  clearDeviceStats();
  appendLog('INFO', 'Disconnected');
  updateControls();
}

// ---------------------------------------------------------------------------
// Backup Workflows
// ---------------------------------------------------------------------------

function setBackupProgress({ phase, doneBytes, totalBytes, percent, bytesPerSec, elapsedMs }) {
  const pct = Math.max(0, Math.min(100, percent || 0));
  $('backup-phase').textContent = phase;
  $('backup-speed').textContent = fmtSpeed(bytesPerSec || 0);
  $('backup-bar-fill').style.width = `${pct.toFixed(1)}%`;
  $('backup-bar-track').setAttribute('aria-valuenow', String(Math.round(pct)));
  $('backup-bytes').textContent = `${fmtBytes(doneBytes || 0)} / ${fmtBytes(totalBytes || 0)} (${pct.toFixed(1)}%)`;
  $('backup-elapsed').textContent = fmtElapsed(elapsedMs || 0);
}

function appendBackupResultRow({ filename, bytes, crc32Val, sha256, verifiedLabel }) {
  $('backup-empty').hidden = true;
  $('backup-results-wrap').hidden = false;
  const tr = document.createElement('tr');
  const cols = [
    { text: filename, cls: 'mono' },
    { text: fmtBytes(bytes), cls: 'num' },
    { text: crc32Val ? hexU32(crc32Val) : '--', cls: 'mono' },
    { text: sha256 || '--', cls: 'mono break-all' },
    { text: verifiedLabel, cls: 'mono' },
  ];
  for (const c of cols) {
    const td = document.createElement('td');
    td.textContent = c.text;
    if (c.cls) td.className = c.cls;
    tr.appendChild(td);
  }
  $('backup-results-body').prepend(tr);
}

async function runBackupTask(kind) {
  if (!state.client || state.busy) return;
  state.busy = true;
  state.abortCtrl = new AbortController();
  updateControls();
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const modelSlug = (state.deviceInfo?.modelName || 'z').toLowerCase();

  try {
    if (kind === 'nor') {
      appendLog('INFO', 'Starting NOR backup...');
      const res = await state.client.backupNOR((p) => {
        setBackupProgress({
          ...p,
          phase: p.phase === 'nor_verify_hash'
            ? t('mobile.backup.phase_nor_verify')
            : t('mobile.backup.phase_nor_read'),
        });
      }, { signal: state.abortCtrl.signal });
      const fname = `${modelSlug}_${stamp}_nor_full.bin`;
      await triggerDownload(fname, res.chunks);
      appendBackupResultRow({
        filename: fname,
        bytes: res.totalBytes,
        crc32Val: res.crc32,
        sha256: res.sha256Hex,
        verifiedLabel: res.verified ? 'NOR_HASH OK' : 'MISMATCH',
      });
      appendLog('OK', `NOR backup done (${fmtBytes(res.totalBytes)}, CRC=${hexU32(res.crc32)}, SHA256=${res.sha256Hex})`);
      setBackupProgress({
        phase: t('mobile.backup.phase_nor_done'),
        doneBytes: res.totalBytes,
        totalBytes: res.totalBytes,
        percent: 100,
        bytesPerSec: (res.totalBytes * 1000) / Math.max(1, res.elapsedMs),
        elapsedMs: res.elapsedMs,
      });
    } else if (kind === 'nand_phys') {
      appendLog('INFO', 'Starting physical NAND backup (2112 B/page)...');
      const res = await state.client.backupNANDPhys(0, null, (p) => {
        setBackupProgress({
          ...p,
          phase: t('mobile.backup.phase_phys_read', { done: p.donePages, total: p.totalPages }),
        });
      }, { signal: state.abortCtrl.signal });
      const fname = `${modelSlug}_${stamp}_nand_phys.bin`;
      await triggerDownload(fname, res.chunks);
      appendBackupResultRow({
        filename: fname,
        bytes: res.totalBytes,
        crc32Val: res.crc32,
        sha256: res.sha256Hex,
        verifiedLabel: `${res.pageCount}x${NAND_PHYS_PAGE_BYTES}B`,
      });
      appendLog('OK', `Physical NAND backup done (${res.pageCount} pages, SHA256=${res.sha256Hex})`);
      setBackupProgress({
        phase: t('mobile.backup.phase_phys_done'),
        doneBytes: res.totalBytes,
        totalBytes: res.totalBytes,
        percent: 100,
        bytesPerSec: (res.totalBytes * 1000) / Math.max(1, res.elapsedMs),
        elapsedMs: res.elapsedMs,
      });
    } else if (kind === 'nand_logical') {
      appendLog('INFO', 'Starting logical NISI NAND backup (2048 B/page)...');
      const res = await state.client.backupNANDLogical(0, null, (p) => {
        setBackupProgress({
          ...p,
          phase: t('mobile.backup.phase_log_read', { done: p.donePages, total: p.totalPages }),
        });
      }, { signal: state.abortCtrl.signal });
      const fname = `${modelSlug}_${stamp}_nand_logical_nisi.bin`;
      await triggerDownload(fname, res.chunks);
      appendBackupResultRow({
        filename: fname,
        bytes: res.totalBytes,
        crc32Val: res.crc32,
        sha256: res.sha256Hex,
        verifiedLabel: `${res.pageCount}x${NAND_MAIN_BYTES}B`,
      });
      appendLog('OK', `Logical NAND backup done (${res.pageCount} pages, magic=${res.nisiMagic}, SHA256=${res.sha256Hex})`);
      setBackupProgress({
        phase: t('mobile.backup.phase_log_done'),
        doneBytes: res.totalBytes,
        totalBytes: res.totalBytes,
        percent: 100,
        bytesPerSec: (res.totalBytes * 1000) / Math.max(1, res.elapsedMs),
        elapsedMs: res.elapsedMs,
      });
    } else if (kind === 'all') {
      appendLog('INFO', 'Starting full backup (NOR + Phys NAND + Logical NAND + manifest.json)...');
      const res = await state.client.backupAll((p) => {
        const stageLabel = p.stage === 'nor'
          ? (p.phase === 'nor_verify_hash' ? t('mobile.backup.phase_all_1v') : t('mobile.backup.phase_all_1'))
          : p.stage === 'nand_phys'
            ? t('mobile.backup.phase_all_2', { done: p.donePages || 0, total: p.totalPages || 0 })
            : t('mobile.backup.phase_all_3', { done: p.donePages || 0, total: p.totalPages || 0 });
        setBackupProgress({ ...p, phase: stageLabel });
      }, {
        signal: state.abortCtrl.signal,
        onArtifact: async (filename, chunks, mime) => {
          appendLog('INFO', `Downloading artifact: ${filename}`);
          await triggerDownload(filename, chunks, mime);
        },
      });

      for (const a of res.manifest.artifacts) {
        appendBackupResultRow({
          filename: a.filename,
          bytes: a.bytes,
          crc32Val: Number.parseInt(a.crc32, 16),
          sha256: a.sha256,
          verifiedLabel: a.verified_against_device_nor_hash ? 'NOR_HASH OK' : a.kind,
        });
      }
      appendBackupResultRow({
        filename: res.manifestName,
        bytes: res.manifestBytes.length,
        crc32Val: null,
        sha256: await sha256Hex(res.manifestBytes),
        verifiedLabel: 'MANIFEST',
      });
      setBackupProgress({
        phase: t('mobile.backup.phase_all_done'),
        doneBytes: 1,
        totalBytes: 1,
        percent: 100,
        bytesPerSec: 0,
        elapsedMs: 0,
      });
      appendLog('OK', `Full backup complete: ${res.manifestName}`);
    }
  } catch (err) {
    appendLog('ERROR', `Backup failed: ${err.message}`);
    $('backup-phase').textContent = t('mobile.common.failed_fmt', { err: err.message });
  } finally {
    state.busy = false;
    state.abortCtrl = null;
    updateControls();
  }
}

// ---------------------------------------------------------------------------
// Flash EG Workflow
// ---------------------------------------------------------------------------

function updateFlashGateButton() {
  const connected = Boolean(state.client && state.transport && state.transport.isOpen);
  const valid = Boolean(state.flashValidation && state.flashValidation.valid);
  const confirmed = $('flash-confirm-input').value.trim() === 'YES';
  $('btn-flash-eg').disabled = state.busy || !connected || !valid || !confirmed;
}

async function revalidateFlashEG() {
  const badge = $('flash-val-badge');
  const msg = $('flash-val-msg');
  if (!state.flashBytes) {
    badge.className = 'badge badge-offline';
    badge.textContent = t('mobile.flash.val_none');
    msg.textContent = '';
    updateFlashGateButton();
    return;
  }

  const maxWindow = state.deviceInfo
    ? (state.deviceInfo.norEgEnd - state.deviceInfo.norBootEnd)
    : 0x5820000;
  const res = validateEG(state.flashBytes, maxWindow);
  state.flashValidation = res;

  $('flash-val-file').textContent = `${state.flashFile || 'sample.bin'} (${fmtBytes(state.flashBytes.length)})`;
  if (!res.valid) {
    badge.className = 'badge badge-err';
    badge.textContent = t('mobile.flash.val_rejected');
    $('flash-val-word').textContent = '--';
    $('flash-val-crc16').textContent = '--';
    $('flash-val-payload').textContent = '--';
    $('flash-val-sha').textContent = '--';
    msg.textContent = t('mobile.flash.val_reject_fmt', { err: res.error });
    appendLog('WARN', `EG pre-check rejected: ${res.error}`);
  } else {
    const digest = await sha256Hex(res.payload);
    badge.className = 'badge badge-ok';
    badge.textContent = t('mobile.flash.val_passed');
    $('flash-val-word').textContent = `${hexU32(res.firstWord)} (op0=${res.op0})`;
    $('flash-val-crc16').textContent = res.trailerStripped
      ? t('mobile.flash.crc16_stripped', { crc: res.crc16.toString(16).padStart(4, '0') })
      : t('mobile.flash.crc16_none');
    $('flash-val-payload').textContent = `${fmtBytes(res.payloadLength)} / ${fmtBytes(maxWindow)}`;
    $('flash-val-sha').textContent = digest;
    msg.textContent = t('mobile.flash.val_ok_msg');
    appendLog('INFO', `EG pre-check OK: ${state.flashFile} payload=${res.payloadLength}B sha256=${digest.slice(0, 16)}...`);
  }
  updateFlashGateButton();
}

function setFlashProgress({ phase, doneBytes, totalBytes, percent, bytesPerSec, elapsedMs }) {
  const pct = Math.max(0, Math.min(100, percent || 0));
  $('flash-phase').textContent = phase;
  $('flash-speed').textContent = bytesPerSec ? fmtSpeed(bytesPerSec) : '--';
  $('flash-bar-fill').style.width = `${pct.toFixed(1)}%`;
  $('flash-bar-track').setAttribute('aria-valuenow', String(Math.round(pct)));
  $('flash-bytes').textContent = `${fmtBytes(doneBytes || 0)} / ${fmtBytes(totalBytes || 0)} (${pct.toFixed(1)}%)`;
  $('flash-elapsed').textContent = fmtElapsed(elapsedMs || 0);
}

async function runFlashEG() {
  if (!state.client || !state.flashBytes || state.busy) return;
  if ($('flash-confirm-input').value.trim() !== 'YES') return;

  state.busy = true;
  state.abortCtrl = new AbortController();
  $('flash-receipt').hidden = true;
  updateControls();

  try {
    appendLog('WARN', `Flashing EG (${state.flashFile}, qual=${state.deviceInfo?.qualLabel || 'unknown'})...`);
    const res = await state.client.flashEG(state.flashBytes, (p) => {
      const label = p.phase === 'baseline_boot_verify'
        ? t('mobile.flash.phase_baseline')
        : p.phase === 'flashing_units'
          ? t('mobile.flash.phase_units', { cur: p.unitCurrent, total: p.unitTotal, unit: p.unitIdx })
          : p.phase === 'verify_eg_hash'
            ? t('mobile.flash.phase_eg_hash')
            : t('mobile.flash.phase_post_boot');
      setFlashProgress({ ...p, phase: label });
    }, { signal: state.abortCtrl.signal });

    setFlashProgress({
      phase: t('mobile.flash.phase_done'),
      doneBytes: res.payloadBytes,
      totalBytes: res.payloadBytes,
      percent: 100,
      bytesPerSec: (res.payloadBytes * 1000) / Math.max(1, res.elapsedMs),
      elapsedMs: res.elapsedMs,
    });

    const receipt = $('flash-receipt');
    receipt.className = 'notice notice-ok mono';
    receipt.textContent =
      `FLASH EG VERIFIED · units=${res.unitsWritten} (${res.startUnit}..${res.endUnit}) · ` +
      `BootCRC ${hexU32(res.bootCrcBefore)} == ${hexU32(res.bootCrcAfter)} · ` +
      `TailCRC ${hexU32(res.tailCrcBefore)} == ${hexU32(res.tailCrcAfter)} · ` +
      `EG SHA256=${res.egSha256Hex}`;
    receipt.hidden = false;
    $('flash-confirm-input').value = '';
    appendLog('OK', receipt.textContent);
    await refreshDeviceState();
  } catch (err) {
    const receipt = $('flash-receipt');
    receipt.className = 'notice notice-err';
    receipt.textContent = t('mobile.common.failed_fmt', { err: err.message });
    receipt.hidden = false;
    $('flash-phase').textContent = t('mobile.common.failed_fmt', { err: err.message });
    appendLog('ERROR', `Flash EG failed: ${err.message}`);
  } finally {
    state.busy = false;
    state.abortCtrl = null;
    updateControls();
  }
}

// ---------------------------------------------------------------------------
// Offline Card-Only Recovery Pack (No USB)
// ---------------------------------------------------------------------------

async function buildCardPack(bytes, sourceLabel) {
  const statusEl = $('card-status');
  const model = $('card-model').value;
  const imageName = $('card-image-name').value.trim() || 'EG_STOCK.BIN';

  try {
    const pack = await generateNknrecManifest({ model, imageName, egBytes: bytes });
    state.cardPack = pack;
    $('card-manifest-preview').textContent = pack.manifestText;
    statusEl.className = 'notice notice-ok';
    statusEl.textContent =
      `OK (${sourceLabel} -> ${pack.imageFilename}, ${fmtBytes(pack.imageBytes.length)}, ` +
      `${pack.validation.trailerStripped ? 'CRC-16 stripped' : 'raw'}, CRC32=${hexU32(pack.crc32)})`;
    statusEl.hidden = false;
    $('btn-card-dl-manifest').disabled = false;
    $('btn-card-dl-image').disabled = false;
    $('btn-card-copy-manifest').disabled = false;
    $('btn-card-dl-image').textContent = t('mobile.cardpack.btn_dl_image_fmt', { name: pack.imageFilename });
    appendLog('OK', `Offline pack built: MODEL=${pack.model} IMAGE=${pack.imageFilename} SHA256=${pack.sha256Hex.slice(0, 16)}...`);
  } catch (err) {
    state.cardPack = null;
    $('card-manifest-preview').textContent = t('mobile.cardpack.preview_fail');
    statusEl.className = 'notice notice-err';
    statusEl.textContent = t('mobile.flash.val_reject_fmt', { err: err.message });
    statusEl.hidden = false;
    $('btn-card-dl-manifest').disabled = true;
    $('btn-card-dl-image').disabled = true;
    $('btn-card-copy-manifest').disabled = true;
    appendLog('WARN', `Offline pack rejected: ${err.message}`);
  }
}

// ---------------------------------------------------------------------------
// Event Wiring
// ---------------------------------------------------------------------------

function wireEvents() {
  $('btn-connect-usb').addEventListener('click', () => {
    connectTransport(new WebUSBCDCTransport(), 'WebUSB CDC-ACM');
  });

  $('btn-connect-mock').addEventListener('click', () => {
    connectTransport(new MockNKNSDevice({ simulatedDelayMs: 0 }), 'MockNKNSDevice (Z8 sim)');
  });

  $('btn-refresh').addEventListener('click', async () => {
    try {
      await refreshDeviceState();
    } catch (err) {
      appendLog('ERROR', `Refresh failed: ${err.message}`);
    }
  });

  $('btn-disconnect').addEventListener('click', disconnectTransport);

  $('btn-backup-all').addEventListener('click', () => runBackupTask('all'));
  $('btn-backup-nor').addEventListener('click', () => runBackupTask('nor'));
  $('btn-backup-nand-phys').addEventListener('click', () => runBackupTask('nand_phys'));
  $('btn-backup-nand-log').addEventListener('click', () => runBackupTask('nand_logical'));

  const abortActive = () => {
    if (state.abortCtrl) {
      state.abortCtrl.abort();
      appendLog('WARN', 'Abort signal sent');
    }
  };
  $('btn-backup-abort').addEventListener('click', abortActive);
  $('btn-flash-abort').addEventListener('click', abortActive);

  $('flash-eg-file').addEventListener('change', async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    state.flashFile = file.name;
    state.flashBytes = new Uint8Array(await file.arrayBuffer());
    await revalidateFlashEG();
  });

  $('btn-flash-gen-sample').addEventListener('click', async () => {
    state.flashFile = 'demo_eg_128k_crc16.bin';
    state.flashBytes = buildDemoEGBytes(128 * 1024, true);
    await revalidateFlashEG();
  });

  $('flash-confirm-input').addEventListener('input', updateFlashGateButton);
  $('btn-flash-eg').addEventListener('click', runFlashEG);

  let cardRawBytes = null;
  let cardSourceName = '';

  $('card-eg-file').addEventListener('change', async (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    cardSourceName = file.name;
    cardRawBytes = new Uint8Array(await file.arrayBuffer());
    await buildCardPack(cardRawBytes, cardSourceName);
  });

  $('btn-card-gen-sample').addEventListener('click', async () => {
    cardSourceName = 'demo_eg_128k_crc16.bin';
    cardRawBytes = buildDemoEGBytes(128 * 1024, true);
    await buildCardPack(cardRawBytes, cardSourceName);
  });

  const rebuildCardIfLoaded = () => {
    if (cardRawBytes) buildCardPack(cardRawBytes, cardSourceName);
  };
  $('card-model').addEventListener('change', rebuildCardIfLoaded);
  $('card-image-name').addEventListener('change', rebuildCardIfLoaded);

  $('btn-card-dl-manifest').addEventListener('click', async () => {
    if (!state.cardPack) return;
    await triggerDownload('NKNREC.TXT', [state.cardPack.manifestBytes], 'text/plain;charset=utf-8');
    appendLog('INFO', 'Downloaded NKNREC.TXT');
  });

  $('btn-card-dl-image').addEventListener('click', async () => {
    if (!state.cardPack) return;
    await triggerDownload(state.cardPack.imageFilename, [state.cardPack.imageBytes], 'application/octet-stream');
    appendLog('INFO', `Downloaded ${state.cardPack.imageFilename}`);
  });

  $('btn-card-copy-manifest').addEventListener('click', async () => {
    if (!state.cardPack) return;
    try {
      await navigator.clipboard.writeText(state.cardPack.manifestText);
      appendLog('INFO', t('mobile.log.copied'));
    } catch {
      appendLog('WARN', t('mobile.log.copy_fallback'));
    }
  });

  const wave4Input = $('wave4-artifact-file');
  if (wave4Input) {
    wave4Input.addEventListener('change', async (ev) => {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const statusEl = $('wave4-artifact-status');
      const raw = new Uint8Array(await file.arrayBuffer());
      const upper = file.name.toUpperCase();
      let res = null;
      if (upper.endsWith('.NKX') || (raw.length >= 4 && raw[0] === 0x4e && raw[1] === 0x4b && raw[2] === 0x4e && raw[3] === 0x58)) {
        res = validateNKNExt(raw);
        if (res.valid) {
          statusEl.className = 'notice notice-ok mono';
          statusEl.textContent =
            `NKNX PASS · ${file.name} · ID=${res.extIdAscii} (${res.displayName} v${res.versionStr}) · ` +
            `${res.payloadSize} B · HDR_CRC=${res.headerCrc32Hex} · PAY_CRC=${res.payloadCrc32Hex}`;
          appendLog('OK', statusEl.textContent);
        }
      } else if (upper.endsWith('.TXT')) {
        res = validateMLStubManifest(raw);
        if (res.valid) {
          statusEl.className = 'notice notice-ok mono';
          statusEl.textContent =
            `ML_STUB.TXT PASS · ${res.model} ${res.fwVer} · ${res.stubFile} (${res.stubSize} B, CRC32=${res.stubCrc32Hex})`;
          appendLog('OK', statusEl.textContent);
        }
      } else {
        const aligned = raw.length > 0 && raw.length <= 4096 && (raw.length & 3) === 0;
        const sum = crc32(raw);
        res = { valid: aligned, error: aligned ? null : `${file.name} (${raw.length} B) outside Cave #0 4096 B / 4B-aligned bounds` };
        if (aligned) {
          statusEl.className = 'notice notice-ok mono';
          statusEl.textContent = `ML_STUB.BIN CHECK OK · ${file.name} · ${raw.length} B (4B-aligned <= 4096 B) · CRC32=${hexU32(sum)}`;
          appendLog('OK', statusEl.textContent);
        }
      }
      if (res && !res.valid) {
        statusEl.className = 'notice notice-err mono';
        statusEl.textContent = `REJECTED · ${file.name}: ${res.error}`;
        appendLog('WARN', statusEl.textContent);
      }
      statusEl.hidden = false;
    });
  }

  $('btn-log-copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(state.logs.join('\n'));
      appendLog('INFO', t('mobile.log.copied'));
    } catch {
      appendLog('WARN', t('mobile.log.copy_fallback'));
    }
  });

  $('btn-log-export').addEventListener('click', async () => {
    const content = state.logs.join('\n') + '\n';
    await triggerDownload(`nknopen_mobile_${Date.now()}.log`, [content], 'text/plain;charset=utf-8');
  });

  $('btn-log-clear').addEventListener('click', () => {
    state.logs.length = 0;
    $('log-output').textContent = '';
    $('log-count').textContent = '0';
  });
}

async function boot() {
  initTheme();
  initTabs();
  renderChordTable();
  wireEvents();
  await initLocale();
  detectEnvironment();
  clearDeviceStats();
  updateControls();
  appendLog('INFO', t('mobile.log.ready'));
}

boot();
