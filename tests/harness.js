'use strict';
/**
 * AEGIS VAULT v1.0.2 test harness — real DOM (jsdom) + real WebCrypto + in-memory IndexedDB.
 */
const fs = require('fs');
const path = require('path');
const { JSDOM, VirtualConsole } = require('jsdom');
const { webcrypto } = require('node:crypto');
const { TextEncoder, TextDecoder } = require('node:util');
const fdb = require('fake-indexeddb');

const HTML_PATH = '/workspace/projects/stealth-vault-app/www/index.html';

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

async function waitFor(fn, timeout = 8000, label = 'condition') {
  const start = Date.now();
  let lastErr = null;
  while (Date.now() - start < timeout) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) { lastErr = e; }
    await sleep(20);
  }
  throw new Error('waitFor timeout: ' + label + (lastErr ? ' (' + lastErr.message + ')' : ''));
}

function bootApp(opts = {}) {
  const html = opts.html || fs.readFileSync(HTML_PATH, 'utf8');
  const errors = [];
  const consoleErrors = [];
  const downloads = [];
  const objectUrls = new Map();
  const dialogs = [];
  let urlCounter = 0;
  const vc = new VirtualConsole();
  vc.on('jsdomError', (e) => {
    // ignore "Not implemented: navigation" noise
    if (e && /Not implemented/.test(e.message || '')) return;
    errors.push(e && e.message ? e.message : String(e));
  });
  vc.on('error', (...a) => consoleErrors.push(a.map(String).join(' ')));
  const dom = new JSDOM(html, {
    url: 'https://localhost/',
    runScripts: 'dangerously',
    pretendToBeVisual: true,
    virtualConsole: vc,
    beforeParse(window) {
      try {
        Object.defineProperty(window, 'crypto', { value: webcrypto, configurable: true, writable: true });
      } catch (e) { errors.push('crypto define failed: ' + e.message); }
      window.indexedDB = new fdb.IDBFactory();
      window.IDBKeyRange = fdb.IDBKeyRange;
      window.TextEncoder = TextEncoder;
      window.TextDecoder = TextDecoder;
      if (typeof window.structuredClone !== 'function') window.structuredClone = structuredClone;
      window.URL.createObjectURL = (blob) => {
        const url = 'blob:https://localhost/' + (++urlCounter);
        objectUrls.set(url, blob);
        return url;
      };
      // v1.0.7: 기기 언어 자동 감지 테스트용 — 기본은 한국어 기기(ko-KR), opts.lang 으로 덮어쓴다
      try {
        const lang = opts.lang || 'ko-KR';
        Object.defineProperty(window.navigator, 'language', { value: lang, configurable: true });
        Object.defineProperty(window.navigator, 'languages', { value: [lang], configurable: true });
      } catch (e) { errors.push('navigator.language define failed: ' + e.message); }
      window.URL.revokeObjectURL = () => {};
      window.HTMLAnchorElement.prototype.click = function () {
        downloads.push({ download: this.download || '', href: this.href || '' });
      };
      window.scrollTo = () => {};
      window.Element.prototype.scrollIntoView = function () {};
      window.alert = (m) => dialogs.push({ type: 'alert', m: String(m) });
      window.confirm = (m) => { dialogs.push({ type: 'confirm', m: String(m) }); return false; };
      window.prompt = (m) => { dialogs.push({ type: 'prompt', m: String(m) }); return null; };
      if (opts.clipboard) {
        window.__copied = [];
        try {
          Object.defineProperty(window.navigator, 'clipboard', {
            value: { writeText: (t) => { window.__copied.push(String(t)); return Promise.resolve(); } },
            configurable: true
          });
        } catch (e) {}
      }
      if (opts.nativeBridge) {
        try { window.LockOnNative = opts.nativeBridge; } catch (e) { errors.push('nativeBridge define failed: ' + e.message); }
      }
      if (opts.seedLocal && typeof opts.seedLocal === 'object') {
        for (const k of Object.keys(opts.seedLocal)) {
          try { window.localStorage.setItem(k, String(opts.seedLocal[k])); } catch (e) {}
        }
      }
    }
  });
  const window = dom.window;
  const document = window.document;

  function $(sel) { return document.querySelector(sel); }
  function $$(sel) { return Array.from(document.querySelectorAll(sel)); }
  function byId(id) { return document.getElementById(id); }
  function clickEl(elOrSel) {
    const el = typeof elOrSel === 'string' ? document.querySelector(elOrSel) : elOrSel;
    if (!el) throw new Error('clickEl: not found ' + elOrSel);
    el.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
    return el;
  }
  function setValue(el, value) {
    if (!el) throw new Error('setValue: element missing');
    el.value = value;
    el.dispatchEvent(new window.Event('input', { bubbles: true }));
    el.dispatchEvent(new window.Event('change', { bubbles: true }));
  }
  function isVisible(id) {
    const el = byId(id);
    if (!el) return false;
    return !el.classList.contains('hidden');
  }
  function makeFile(name, type, content) {
    const data = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
    return new window.File([data], name, { type });
  }
  function setPickerFile(file) {
    const input = document.getElementById('filePickerInput');
    if (!input) throw new Error('no file picker input');
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    input.dispatchEvent(new window.Event('change', { bubbles: true }));
    return input;
  }
  function toastText() { return byId('toast') ? byId('toast').textContent : ''; }

  /* ---------- 3x3 pattern pad: canvas logical dot centers (60|150|240) ---------- */
  function drawPattern(dots, opts2 = {}) {
    const canvas = opts2.canvas || byId('patternPad') || byId('setupPad') || byId('patternSetupPad');
    if (!canvas) throw new Error('drawPattern: no canvas');
    const pt = (i) => ({ x: 60 + (i % 3) * 90, y: 60 + Math.floor(i / 3) * 90 });
    const down = pt(dots[0]);
    canvas.dispatchEvent(new window.MouseEvent('pointerdown', { bubbles: true, clientX: down.x, clientY: down.y }));
    for (let k = 1; k < dots.length; k++) {
      const p = pt(dots[k]);
      window.dispatchEvent(new window.MouseEvent('pointermove', { bubbles: true, clientX: p.x, clientY: p.y }));
    }
    const up = pt(dots[dots.length - 1]);
    window.dispatchEvent(new window.MouseEvent('pointerup', { bubbles: true, clientX: up.x, clientY: up.y }));
  }

  /** 최초 실행: 패턴 2회 확인 → (v1.0.4) 바로 금고 생성·문 열림 / (v1.0.3 레거시 fixture) 복구 코드 화면 → [금고 시작하기]. 반환: 레거시 복구 코드(신버전은 null) */
  async function setupVault(dots, opts2 = {}) {
    await waitFor(() => byId('setupScreen') && !byId('setupScreen').classList.contains('hidden'), 6000, 'setup screen');
    drawPattern(dots, { canvas: byId('setupPad') });
    await waitFor(() => byId('setupTitle') && /한 번 더|once more/.test(byId('setupTitle').textContent), 5000, 'setup confirm stage');
    drawPattern(dots, { canvas: byId('setupPad') });
    const hasReveal = !!byId('revealScreen');
    if (hasReveal) {
      await waitFor(() => byId('revealScreen') && !byId('revealScreen').classList.contains('hidden'), 25000, 'recovery reveal screen');
      const code = byId('recoveryRevealCode').textContent.trim();
      if (opts2.stopAtReveal) return code;
      if (byId('recoveryStartBtn').disabled !== true) throw new Error('recoveryStartBtn should be disabled before ack');
      byId('recoveryAck').checked = true;
      byId('recoveryAck').dispatchEvent(new window.Event('change', { bubbles: true }));
      clickEl(byId('recoveryStartBtn'));
      await waitFor(() => byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden'), 5000, 'vault opened after setup');
      return code;
    }
    await waitFor(() => byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden'), 25000, 'vault opened after setup (v1.0.4)');
    return null;
  }

  async function unlockWithPattern(dots, timeout = 25000) {
    if (byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden')) return true;
    try {
      await waitFor(() => byId('lockScreen') && !byId('lockScreen').classList.contains('hidden'), 4000, 'lock screen visible');
    } catch (e) { return false; }
    drawPattern(dots, { canvas: byId('patternPad') });
    try {
      await waitFor(() => byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden'), timeout, 'vault opened with pattern');
      return true;
    } catch (e) {
      return false;
    }
  }

  async function lock() {
    if (!byId('vaultScreen') || byId('vaultScreen').classList.contains('hidden')) throw new Error('lock(): vault not visible');
    clickEl(byId('lockBtn'));
    await waitFor(() => byId('lockScreen') && !byId('lockScreen').classList.contains('hidden'), 4000, 'lock screen after lock');
  }

  function clickLockPin(pin) {
    for (const ch of String(pin)) {
      const btn = document.querySelector('.pin-key[data-pkey="' + ch + '"]');
      if (!btn) throw new Error('no pin key ' + ch);
      clickEl(btn);
    }
    clickEl(document.querySelector('.pin-key[data-pkey="ok"]'));
  }

  async function submitRecoveryCode(code, timeout = 15000) {
    await waitFor(() => byId('recoveryInput'), 4000, 'recovery modal');
    setValue(byId('recoveryInput'), code);
    clickEl(byId('recoverySubmitBtn'));
    try {
      await waitFor(() => byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden'), timeout, 'vault opened with recovery code');
      return true;
    } catch (e) {
      return false;
    }
  }

  /** 레거시(v1.0.0~1.0.1) 금고용: 구버전 HTML을 부팅해 PIN 금고를 만든다 */
  async function createLegacyVaultOldHtml(oldApp, pin, opts2 = {}) {
    await waitFor(() => oldApp.byId('setupPin'), 5000, 'legacy setup modal');
    const recoveryCode = oldApp.byId('setupRecoveryCode') ? oldApp.byId('setupRecoveryCode').textContent.trim() : '';
    oldApp.setValue(oldApp.byId('setupPin'), pin);
    oldApp.setValue(oldApp.byId('setupPin2'), pin);
    oldApp.byId('setupAck').checked = true;
    oldApp.clickEl(oldApp.byId('setupCreate'));
    await waitFor(() => oldApp.byId('vaultScreen') && !oldApp.byId('vaultScreen').classList.contains('hidden'), 20000, 'legacy vault opened');
    return recoveryCode;
  }

  function switchTab(tab) {
    const btn = document.querySelector('.vault-tab[data-tab="' + tab + '"]');
    clickEl(btn);
  }
  async function addNote(title, body) {
    switchTab('notes');
    await waitFor(() => byId('fabBtn'), 3000, 'notes fab');
    clickEl(byId('fabBtn'));
    await waitFor(() => byId('noteTitle'), 3000, 'note editor');
    setValue(byId('noteTitle'), title);
    setValue(byId('noteBody'), body);
    clickEl(byId('noteSaveBtn'));
    await waitFor(() => !byId('noteTitle') && byId('vaultMain').textContent.indexOf(title.slice(0, 20)) >= 0, 5000, 'note saved');
  }
  async function addPhoto(file) {
    switchTab('photos');
    await waitFor(() => byId('fabBtn'), 3000, 'photos fab');
    clickEl(byId('fabBtn'));
    await waitFor(() => byId('filePickerInput'), 3000, 'photo picker');
    setPickerFile(file);
    await waitFor(() => document.querySelectorAll('.photo-thumb').length > 0, 8000, 'photo thumb');
  }
  async function addFile(file) {
    switchTab('files');
    await waitFor(() => byId('fabBtn'), 3000, 'files fab');
    clickEl(byId('fabBtn'));
    await waitFor(() => byId('filePickerInput'), 3000, 'file picker');
    setPickerFile(file);
    await waitFor(() => document.querySelectorAll('.item-card').length > 0, 8000, 'file row');
  }
  async function dumpStorage() {
    const out = { local: {}, idb: [] };
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i);
      out.local[k] = window.localStorage.getItem(k);
    }
    const recs = await new Promise((resolve, reject) => {
      const req = window.indexedDB.open('aegis_vault_store_v1', 1);
      req.onupgradeneeded = () => { if (!req.result.objectStoreNames.contains('records')) req.result.createObjectStore('records', { keyPath: 'id' }); };
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('records')) { resolve([]); return; }
        const tx = db.transaction('records', 'readonly');
        const r = tx.objectStore('records').getAll();
        r.onsuccess = () => resolve(r.result || []);
        r.onerror = () => reject(r.error);
      };
    });
    for (const rec of recs) {
      const iv = new Uint8Array(rec.iv);
      const ct = new Uint8Array(rec.ct);
      out.idb.push({
        id: rec.id,
        ivLen: iv.length,
        ctLen: ct.length,
        ivLatin1: Buffer.from(iv).toString('latin1'),
        ctLatin1: Buffer.from(ct).toString('latin1'),
        ivB64: Buffer.from(iv).toString('base64'),
        ctB64: Buffer.from(ct).toString('base64'),
        recordKeys: Object.keys(rec),
        raw: Buffer.concat([Buffer.from(iv), Buffer.from(ct)])
      });
    }
    return out;
  }
  function storageSearchText(dump) {
    let s = JSON.stringify(dump.local) + '\n';
    for (const r of dump.idb) {
      s += r.id + '\n' + r.ivLatin1 + '\n' + r.ctLatin1 + '\n' + r.ivB64 + '\n' + r.ctB64 + '\n';
    }
    return s;
  }
  async function seedIdb(idbRecords) {
    await new Promise((resolve, reject) => {
      const req = window.indexedDB.open('aegis_vault_store_v1', 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('records')) db.createObjectStore('records', { keyPath: 'id' });
      };
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('records')) { resolve(); return; }
        const tx = db.transaction('records', 'readwrite');
        const store = tx.objectStore('records');
        for (const rec of idbRecords) {
          const iv = Buffer.from(rec.ivB64, 'base64');
          const ct = Buffer.from(rec.ctB64, 'base64');
          const ivBuf = new window.Uint8Array(iv.length); ivBuf.set(iv);
          const ctBuf = new window.Uint8Array(ct.length); ctBuf.set(ct);
          store.put({ id: rec.id, iv: ivBuf.buffer, ct: ctBuf.buffer });
        }
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      };
    });
  }
  function getDownloads() { return downloads; }
  function getBlobForUrl(url) { return objectUrls.get(url); }
  async function readBlob(blob) {
    if (blob && typeof blob.text === 'function') return blob.text();
    return new Promise((resolve, reject) => {
      const fr = new window.FileReader();
      fr.onload = () => resolve(String(fr.result));
      fr.onerror = () => reject(fr.error);
      fr.readAsText(blob);
    });
  }
  function cleanup() { try { dom.window.close(); } catch (e) {} }
  function probe() { return typeof window.__aegisProbe === 'function' ? window.__aegisProbe() : null; }
  function skipDoor() {
    // v1.0.6: 금고 문 영상의 건너뛰기 버튼 제거 — 화면 버튼 대신 Android 하드웨어 뒤로가기(__aegisBack)로 문 영상만 닫는다(테스트 단축용)
    if (byId('doorOverlay') && !byId('doorOverlay').classList.contains('hidden') && typeof window.__aegisBack === 'function') window.__aegisBack();
  }

  return {
    dom, window, document, errors, consoleErrors, dialogs,
    $, $$, byId, clickEl, setValue, isVisible, makeFile, setPickerFile, toastText,
    drawPattern, setupVault, unlockWithPattern, lock, clickLockPin, submitRecoveryCode,
    createLegacyVaultOldHtml, switchTab, addNote, addPhoto, addFile,
    dumpStorage, storageSearchText, seedIdb, getDownloads, getBlobForUrl, readBlob, cleanup, sleep, waitFor,
    probe, skipDoor
  };
}

/** Android Keystore 브리지(window.LockOnNative) 목업 — Node HMAC-SHA256(pepper, input) + v1.0.5 blob 브리지 */
function makeNativeBridge(pepper, opts = {}) {
  const nodeCrypto = require('node:crypto');
  const pepperBuf = Buffer.from(pepper || 'TEST_PEPPER_32BYTES_0123456789', 'utf8');
  const calls = { derive: [], save: [], info: 0, available: 0, sessionKey: [], lockSession: 0, blobImport: [], blobExport: [], blobDelete: [], wipeBlobs: 0 };
  const bridge = {
    isKeystoreAvailable() { calls.available++; if (opts.available === false) return false; if (opts.availabilityError) throw new Error('keystore unavailable'); return true; },
    keystoreBindingInfo() { calls.info++; return JSON.stringify({ available: opts.available !== false, algorithm: 'AES-256-GCM', hmac: 'HMAC-SHA256', hardwareBacked: opts.hardwareBacked !== false, keyAlias: 'lockon_device_master_key' }); },
    deriveBinding(input) {
      calls.derive.push(String(input));
      if (opts.deriveError) throw new Error('keystore derive error');
      if (opts.deriveNull) return null;
      return nodeCrypto.createHmac('sha256', pepperBuf).update(String(input), 'utf8').digest('base64');
    },
    saveDocument(filename, mime, base64Data) {
      calls.save.push({ filename: String(filename), mime: String(mime), base64Data: String(base64Data || '') });
      if (opts.saveReturn) return opts.saveReturn;
      return 'started';
    },
    /* ---------- v1.0.5: 네이티브 스트리밍 청크 암호화 저장소 브리지 ---------- */
    setSessionKey(base64Key) {
      calls.sessionKey.push(String(base64Key));
      if (opts.sessionKeyReturn === false) return false;
      return true;
    },
    lockSession() { calls.lockSession++; },
    hasSessionKey() { return calls.sessionKey.length > 0 && calls.lockSession < calls.sessionKey.length; },
    pickImportBlob(kind, maxBytes) {
      calls.blobImport.push({ kind: String(kind), maxBytes: Number(maxBytes) });
      if (opts.importReturn) return opts.importReturn;
      return 'started';
    },
    exportBlob(blobId, filename, mime) {
      calls.blobExport.push({ blobId: String(blobId), filename: String(filename), mime: String(mime) });
      if (opts.exportReturn) return opts.exportReturn;
      return 'started';
    },
    deleteBlob(blobId) {
      calls.blobDelete.push(String(blobId));
      if (opts.deleteReturn) return opts.deleteReturn;
      return 'ok';
    },
    getStorageInfo() {
      if (opts.storageInfo !== undefined) return JSON.stringify(opts.storageInfo);
      return JSON.stringify({ available: true, freeBytes: 12 * 1024 * 1024 * 1024, vaultUsedBytes: 0, blobCount: 0, blobBytes: 0 });
    },
    getBlobInfo(blobId) { return JSON.stringify({ exists: false, blobId: String(blobId) }); },
    wipeBlobs() { calls.wipeBlobs++; return 'ok:0'; }
  };
  return { bridge, calls };
}

module.exports = { bootApp, makeNativeBridge, waitFor, sleep, HTML_PATH };
