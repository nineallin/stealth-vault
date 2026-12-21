'use strict';
/**
 * AEGIS VAULT test harness — real DOM (jsdom) + real WebCrypto + in-memory IndexedDB.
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
      window.URL.revokeObjectURL = () => {};
      window.HTMLAnchorElement.prototype.click = function () {
        downloads.push({ download: this.download || '', href: this.href || '' });
      };
      window.scrollTo = () => {};
      window.Element.prototype.scrollIntoView = function () {};
      window.alert = (m) => dialogs.push({ type: 'alert', m: String(m) });
      window.confirm = (m) => { dialogs.push({ type: 'confirm', m: String(m) }); return false; };
      window.prompt = (m) => { dialogs.push({ type: 'prompt', m: String(m) }); return null; };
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

  function clickKey(key) {
    const btn = document.querySelector('.calc-key[data-key="' + key + '"]');
    if (!btn) throw new Error('no calc key ' + key);
    btn.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
  }
  function typeDigits(digits) {
    for (const ch of String(digits)) clickKey(ch);
  }
  function clickEl(elOrSel) {
    const el = typeof elOrSel === 'string' ? document.querySelector(elOrSel) : elOrSel;
    if (!el) throw new Error('clickEl: not found ' + elOrSel);
    el.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
    return el;
  }
  function setValue(el, value) {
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

  async function createVault(pin, opts2 = {}) {
    await waitFor(() => byId('setupPin'), 5000, 'setup modal');
    setValue(byId('setupPin'), pin);
    if (opts2.pin2 !== undefined) setValue(byId('setupPin2'), opts2.pin2); else setValue(byId('setupPin2'), pin);
    if (opts2.ack !== false) byId('setupAck').checked = true;
    clickEl(byId('setupCreate'));
    if (opts2.expectFail) return null;
    await waitFor(() => byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden'), 15000, 'vault opened after setup');
    return true;
  }
  async function unlockWithPin(pin, timeout = 15000) {
    const sel = document.querySelector('#vaultScreen:not(.hidden)');
    if (sel) return true;
    clickKey('AC');
    typeDigits(pin);
    clickKey('=');
    try {
      await waitFor(() => byId('vaultScreen') && !byId('vaultScreen').classList.contains('hidden'), timeout, 'vault opened with pin');
      return true;
    } catch (e) {
      return false;
    }
  }
  function lock() { clickEl(byId('lockBtn')); }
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
    // searchable view: localStorage JSON + every record's iv/ct as latin1 AND base64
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

  return {
    dom, window, document, errors, consoleErrors, dialogs,
    $, $$, byId, clickKey, typeDigits, clickEl, setValue, isVisible, makeFile, setPickerFile,
    toastText, createVault, unlockWithPin, lock, switchTab, addNote, addPhoto, addFile,
    dumpStorage, storageSearchText, seedIdb, getDownloads, getBlobForUrl, readBlob, cleanup, sleep, waitFor
  };
}

module.exports = { bootApp, waitFor, sleep, HTML_PATH };
