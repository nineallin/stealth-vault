'use strict';
/**
 * LockOn (락온, 옛 AEGIS VAULT) v1.0.3 — 보안·기능 전수 자동 검증
 * 실행: node run-tests.js
 * 실제 DOM(jsdom) + 실제 WebCrypto(PBKDF2/AES-GCM) + IndexedDB(fake-indexeddb)에서
 * 배포용 www/index.html 을 그대로 구동해 검증한다.
 */
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const { webcrypto } = require('node:crypto');
const { bootApp, waitFor, sleep, HTML_PATH } = require('./harness');
const subtle = webcrypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

const TEST_DIR = '/workspace/tmp/aegisvault';
const RESULTS_PATH = path.join(TEST_DIR, 'test-results.txt');
const PROJECT = '/workspace/projects/stealth-vault-app';

let pass = 0, fail = 0;
const failures = [];
function assert(cond, msg) {
  if (cond) { pass++; }
  else { fail++; failures.push(msg); console.log('    ✗ FAIL: ' + msg); }
}
function assertEq(actual, expected, msg) {
  assert(actual === expected, msg + ' (expected ' + JSON.stringify(expected) + ', got ' + JSON.stringify(actual) + ')');
}
const resultsLog = [];
async function test(name, fn) {
  const t = Date.now();
  const startFail = fail;
  console.log('\n▶ ' + name);
  try {
    await fn();
  } catch (e) {
    fail++;
    failures.push(name + ' threw: ' + (e && e.stack ? e.stack : e));
    console.log('    ✗ THREW: ' + (e && e.stack ? e.stack : e));
  }
  const d = Date.now() - t;
  const line = (fail === startFail ? 'PASS' : 'FAIL') + ' | ' + name + ' | ' + d + 'ms';
  resultsLog.push(line);
  console.log('  ' + line);
}
function b64(s) { return Buffer.from(s, 'base64'); }
function normalizeCode(c) { return String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }
function guardOf(app) { return JSON.parse(app.window.localStorage.getItem('av_guard') || '{}'); }
function headersOf(app) {
  try { return JSON.parse(app.window.localStorage.getItem('av_hdrs') || '{"list":[]}').list; } catch (e) { return []; }
}
function intrusionsOf(app) {
  try { return JSON.parse(app.window.localStorage.getItem('av_intr') || '[]'); } catch (e) { return []; }
}
function ptnOf(app) { try { return JSON.parse(app.window.localStorage.getItem('av_ptn') || 'null'); } catch (e) { return null; } }
function uiPrefOf(app) { try { return JSON.parse(app.window.localStorage.getItem('av_ui') || 'null'); } catch (e) { return null; } }
function optOf(app) { try { return JSON.parse(app.window.localStorage.getItem('av_opt') || 'null'); } catch (e) { return null; } }
function clearCooldownOnly(app) {
  const g = guardOf(app); g.lockUntil = 0; app.window.localStorage.setItem('av_guard', JSON.stringify(g));
}
function clearLockout(app) {
  const g = guardOf(app); g.lockUntil = 0; g.patternLockUntil = 0;
  app.window.localStorage.setItem('av_guard', JSON.stringify(g));
}
function localStorageKeyNames(dump) { return Object.keys(dump.local || {}).join(','); }

/** Independent crypto verification using Node WebCrypto directly against raw storage. */
async function cryptoMapForSecret(app, secret) {
  const dump = await app.dumpStorage();
  if (!dump.local.av_hdrs) return null;
  const headers = JSON.parse(dump.local.av_hdrs).list;
  let meta = null, slot = -1;
  for (let hi = 0; hi < headers.length; hi++) {
    const h = headers[hi];
    try {
      const baseKey = await subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveKey']);
      const kek = await subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(b64(h.salt)), iterations: h.it, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b64(h.iv)) }, kek, new Uint8Array(b64(h.ct)));
      meta = JSON.parse(dec.decode(pt)); meta.__hdrSlot = hi; slot = hi; break;
    } catch (e) { /* try next header */ }
  }
  if (!meta) return null;
  const dek = await subtle.importKey('raw', new Uint8Array(b64(meta.dek)), { name: 'AES-GCM' }, false, ['decrypt']);
  const decrypted = [];
  for (const rec of dump.idb) {
    try {
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(Buffer.from(rec.ivB64, 'base64')) }, dek, new Uint8Array(Buffer.from(rec.ctB64, 'base64')));
      const obj = JSON.parse(dec.decode(pt));
      obj.__recordId = rec.id;
      decrypted.push(obj);
    } catch (e) { /* other vault or tampered */ }
  }
  return { meta, slot, headers, decrypted };
}

function makeTinyPng() {
  return Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64');
}

/* ---------- shared pattern fixtures ---------- */
const PAT = [0, 1, 2, 5, 8];
const PAT_STR = '0-1-2-5-8';
const PAT2 = [2, 1, 0, 3, 4];
const PAT2_STR = '2-1-0-3-4';
const PAT3 = [4, 0, 3, 6, 7];
const PAT3_STR = '4-0-3-6-7';
const WRONG = [0, 3, 6, 7];
const PAT_L = [1, 4, 7, 8, 5];
const PAT_L_STR = '1-4-7-8-5';
const PAT_D = [6, 3, 0, 1];
const PAT_D_STR = '6-3-0-1';
const PIN = '482913';

async function registerPatternViaUI(app, dots) {
  app.switchTab('security');
  await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern setup pad');
  app.drawPattern(dots, { canvas: app.byId('patternSetupPad') });
  await waitFor(() => app.byId('patternSetupMsg') && app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'pattern confirm stage');
  app.drawPattern(dots, { canvas: app.byId('patternSetupPad') });
  await waitFor(() => app.byId('patternChangeBtn'), 15000, 'pattern registered');
}
async function recoveryExpectFail(app, code) {
  await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery input');
  app.setValue(app.byId('recoveryInput'), code);
  app.clickEl(app.byId('recoverySubmitBtn'));
  await waitFor(() => app.byId('recoveryError') && app.byId('recoveryError').textContent.includes('일치하지'), 10000, 'recovery rejected');
  return app.byId('vaultScreen').classList.contains('hidden');
}
async function recoverySubmitOpenModal(app, code) {
  app.setValue(app.byId('recoveryInput'), code);
  app.clickEl(app.byId('recoverySubmitBtn'));
  await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'vault opened with recovery code');
}
function oldCalcPin(oldApp, pin) {
  for (const ch of String(pin)) oldApp.clickEl(oldApp.document.querySelector('.calc-key[data-key="' + ch + '"]'));
  oldApp.clickEl(oldApp.document.querySelector('.calc-key[data-key="="]'));
}
function pngSize(buf) {
  if (buf.slice(0, 8).toString('hex') !== '89504e470d0a1a0a') throw new Error('not a PNG');
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20), bitDepth: buf[24], colorType: buf[25] };
}
async function drawWrongTimes(app, n, labelPrefix) {
  for (let i = 1; i <= n; i++) {
    if (guardOf(app).patternLockUntil > Date.now()) clearLockout(app);
    app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
    await waitFor(() => guardOf(app) && guardOf(app).pfails === i, 10000, (labelPrefix || 'wrong') + ' pfails=' + i);
  }
}

/* ============================================================ */
async function main() {

  /* ---------- 1. 첫 화면: 패턴 설정 2회 확인 · 복구 코드 1회 표시 ---------- */
  await test('1. 최초 실행 첫 화면: 휴대폰 잠금화면 스타일 패턴 설정(최소 4점·2회 확인) → 복구 코드 1회 확인 → 금고 시작하기', async () => {
    const app = bootApp({ clipboard: true });
    try {
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen visible on first run');
      assert(!app.isVisible('lockScreen'), 'lock screen hidden on first run');
      assert(!app.isVisible('vaultScreen'), 'vault hidden on first run');
      assert(!app.isVisible('revealScreen'), 'reveal hidden on first run');
      assertEq(app.byId('calcScreen'), null, 'calculator disguise screen removed');
      assertEq(app.document.querySelectorAll('.calc-key, #calcKeypad, #calcMain').length, 0, 'no calculator keypad/display elements');
      assert(/^\d{2}:\d{2}$/.test(app.byId('setupClock').textContent), 'setup screen shows phone-style clock HH:MM');
      assert(app.byId('setupDate').textContent.length > 0, 'setup screen shows date line');
      assert(app.document.querySelector('#setupScreen .lock-icon svg') !== null, 'lock icon shown');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'stage 1 title exact');
      assert(app.byId('setupPad') !== null, '3x3 pattern setup pad present');

      // 3점 패턴은 최소 4점 규칙으로 거부
      app.drawPattern([0, 1, 2], { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupMsg').textContent.includes('4개 이상'), 3000, 'min 4 dots rejected');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'still stage 1 after short pattern');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'no headers created by rejected short pattern');

      // 1단계 통과 → 2단계 확인 문구
      app.drawPattern([0, 1, 2, 5], { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupTitle').textContent === '확인을 위해 한 번 더 그려 주세요', 3000, 'stage 2 confirm title exact');
      // 불일치 → 처음부터 다시
      app.drawPattern([6, 3, 0, 1], { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupTitle').textContent === '잠금 해제 패턴을 그려 주세요', 3000, 'mismatch resets to stage 1');
      assert(app.byId('setupMsg').textContent.includes('일치하지 않습니다'), 'mismatch notice shown');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'mismatch creates no headers');

      // 정상 2회 일치 → 금고 생성 → 복구 코드 화면
      const code = await app.setupVault(PAT, { stopAtReveal: true });
      assert(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(code), 'recovery code format XXXX-XXXX-XXXX-XXXX');
      assert(app.isVisible('revealScreen'), 'recovery reveal screen shown right after pattern save');
      assertEq(app.byId('recoveryRevealCode').textContent.trim(), code, 'recovery code shown once on reveal screen');
      assertEq(app.byId('recoveryStartBtn').disabled, true, '[금고 시작하기] disabled until recovery code acknowledged');
      assertEq(app.byId('recoveryStartBtn').textContent, '금고 시작하기', 'start button label exact');
      assert(!app.isVisible('vaultScreen'), 'vault not visible until [금고 시작하기]');

      // 복사 버튼
      app.clickEl(app.byId('recoveryCopyBtn'));
      await waitFor(() => app.window.__copied.length === 1, 3000, 'copy button writes recovery code to clipboard');
      assertEq(app.window.__copied[0], code, 'copied text = recovery code');
      assert(app.toastText().includes('복사'), 'copy toast shown');

      // 체크 후 [금고 시작하기] → 메인 금고
      app.byId('recoveryAck').checked = true;
      app.byId('recoveryAck').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(app.byId('recoveryStartBtn').disabled, false, '[금고 시작하기] enabled after ack');
      app.clickEl(app.byId('recoveryStartBtn'));
      await waitFor(() => app.isVisible('vaultScreen'), 4000, 'vault opened via [금고 시작하기]');
      assert(!app.isVisible('revealScreen') && !app.isVisible('setupScreen'), 'only vault visible after start');

      // 헤더: 패턴 + 복구 코드 = 2개, 각기 독립 랜덤 솔트, 평문 저장 없음
      const headers = headersOf(app);
      assertEq(headers.length, 2, 'new vault headers = pattern + recovery (2)');
      assert(headers[0].salt !== headers[1].salt, 'pattern/recovery headers use independent random salts');
      assert(headers[0].iv !== headers[1].iv, 'pattern/recovery headers use independent IVs');
      assertEq(ptnOf(app).count, 1, 'pattern count = 1');
      assertEq(app.byId('vaultStatusLabel').textContent, '암호화 활성', 'vault status label');

      // 독립 암호학 검증: 패턴 KEK·복구 코드 KEK가 같은 DEK를 래핑
      const patMap = await cryptoMapForSecret(app, PAT_STR);
      const recMap = await cryptoMapForSecret(app, normalizeCode(code));
      assert(!!patMap && !!recMap, 'pattern and recovery secrets both decrypt their own headers');
      assertEq(patMap.meta.type, 'pattern', 'header[0] payload type = pattern');
      assertEq(recMap.meta.type, 'recovery', 'header[1] payload type = recovery');
      assertEq(patMap.meta.kindId, 'real', 'pattern header kindId = real');
      assertEq(patMap.meta.dek, recMap.meta.dek, 'pattern KEK and recovery KEK wrap the SAME DEK');
      assertEq(patMap.meta.vaultId, recMap.meta.vaultId, 'both headers reference the same vault');
      assertEq(app.errors.length, 0, 'no runtime errors in first-run setup test');
    } finally { app.cleanup(); }
  });

  /* ---------- 2. PBKDF2 + AES-256-GCM 저장소 평문 부재 ---------- */
  await test('2. PBKDF2(310,000)+AES-256-GCM 암호화 및 저장소 평문 0바이트 증명(패턴·복구 코드·메모·사진·파일)', async () => {
    const app = bootApp();
    try {
      const RECOVERY = await app.setupVault(PAT);
      const NOTE_TITLE = '프로젝트 계약서 메모';
      const NOTE_BODY = 'CONFIDENTIAL_MEMO_BODY_7f3a9c — 급여 협상 조건과 타임라인';
      await app.addNote(NOTE_TITLE, NOTE_BODY);
      const photoName = 'secret-holiday-photo.png';
      await app.addPhoto(app.makeFile(photoName, 'image/png', makeTinyPng()));
      const fileName = 'top-secret-salary.txt';
      const fileContent = 'CONFIDENTIAL_SALARY_987654321\n<secret>payroll</secret>';
      await app.addFile(app.makeFile(fileName, 'text/plain', fileContent));

      // 헤더 구조 검증
      const headers = headersOf(app);
      assertEq(headers.length, 2, 'headers = pattern + recovery (2)');
      for (const h of headers) {
        assertEq(h.kdf, 'PBKDF2-SHA256', 'header kdf');
        assertEq(h.it, 310000, 'header iterations = 310,000');
        assertEq(b64(h.salt).length, 16, 'header salt = 16 bytes');
        assertEq(b64(h.iv).length, 12, 'header iv = 12 bytes');
        assert(b64(h.ct).length >= 16 + 32, 'header ct contains GCM tag + wrapped DEK');
        assertEq(Object.keys(h).sort().join(','), 'ct,it,iv,kdf,salt', 'header fields are opaque (no pattern/secret stored)');
      }

      // IDB 레코드 구조 검증
      const dump = await app.dumpStorage();
      assertEq(dump.idb.length, 4, 'IDB records = settings + note + photo + file (4)');
      const ivSet = new Set();
      for (const rec of dump.idb) {
        assertEq(rec.ivLen, 12, 'each item has 12-byte random IV');
        assert(rec.ctLen >= 16 + 10, 'ciphertext includes 16-byte GCM tag');
        ivSet.add(rec.ivB64);
        assertEq(rec.recordKeys.slice().sort().join(','), 'ct,id,iv', 'raw record fields limited to id/iv/ct');
      }
      assertEq(ivSet.size, 4, 'all item IVs are unique');

      // 평문·패턴·복구 코드 0건 검증 (localStorage + IDB 원문/Base64 전체)
      const hay = app.storageSearchText(dump);
      const secrets = [
        PAT_STR, '01258', Buffer.from(PAT_STR, 'utf8').toString('base64'), Buffer.from('01258', 'utf8').toString('base64'),
        RECOVERY, normalizeCode(RECOVERY),
        NOTE_TITLE, NOTE_BODY, 'CONFIDENTIAL_MEMO_BODY_7f3a9c', photoName, fileName, 'CONFIDENTIAL_SALARY_987654321', 'payroll', '급여 협상'
      ];
      for (const s of secrets) assert(!hay.includes(s), 'raw storage does NOT contain plaintext: ' + s);
      const localStr = JSON.stringify(dump.local);
      assert(!localStr.includes('"title"') && !localStr.includes('"body"'), 'localStorage has no note fields');
      assert(!localStorageKeyNames(dump).toLowerCase().includes('pattern') && !localStorageKeyNames(dump).toLowerCase().includes('recovery'), 'no pattern/recovery-named localStorage keys');
      assertEq(localStorageKeyNames(dump).split(',').sort().join(','), 'av_guard,av_hdrs,av_ptn', 'localStorage holds only opaque headers, non-secret pattern count, and zeroed guard');
      assertEq(dump.local.av_ptn, JSON.stringify({ count: 1 }), 'av_ptn stores count only');

      // 잠금 → 잠금 화면 → 패턴 재입력 → 복호화 확인
      await app.lock();
      assert(app.isVisible('lockScreen'), 'locked: lock screen shown');
      assert(!app.isVisible('vaultScreen'), 'locked: vault hidden');
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'locked: decrypted vault DOM wiped');
      assertEq(app.byId('lockTitle').textContent, '패턴으로 잠금 해제', 'lock title');
      assert(/^\d{2}:\d{2}$/.test(app.byId('lockClock').textContent), 'lock screen shows phone-style clock');
      assertEq(app.byId('forgotBtn').textContent, '패턴을 잊으셨나요?', 'recovery fallback button label');
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock with correct pattern');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'note title decrypted after unlock');
      app.switchTab('photos');
      await waitFor(() => app.document.querySelectorAll('.photo-thumb').length === 1, 3000, 'photo grid');
      assertEq(app.document.querySelector('.photo-thumb img').getAttribute('alt'), photoName, 'photo name decrypted');
      app.switchTab('files');
      await waitFor(() => app.document.querySelectorAll('.item-card').length === 1, 3000, 'file list');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('fileTextPreview'), 3000, 'file detail preview');
      assertEq(app.byId('fileTextPreview').textContent, fileContent, 'file text preview decrypted exactly');
      app.clickEl(app.byId('detailDownloadBtn'));
      const dls = app.getDownloads();
      assert(dls.length >= 1, 'download triggered');
      const lastDl = dls[dls.length - 1];
      assert(lastDl.download.includes('top-secret'), 'download filename set');
      const blob = app.getBlobForUrl(lastDl.href);
      assert(!!blob, 'download blob created');
      const text = await app.readBlob(blob);
      assertEq(text, fileContent, 'decrypted download content matches original');
      app.clickEl(app.byId('detailCloseBtn'));

      // AES-GCM 무결성: 암호문 1바이트 변조 시 해당 아이템만 인증 실패로 제외
      await app.lock();
      const recs = (await app.dumpStorage()).idb;
      const cmap = await cryptoMapForSecret(app, PAT_STR);
      const noteRec = cmap.decrypted.find(o => o.kind === 'note');
      const target = recs.find(r => r.id === noteRec.__recordId);
      assert(!!target, 'located encrypted note record for tamper test');
      await new Promise((resolve, reject) => {
        const req = app.window.indexedDB.open('aegis_vault_store_v1', 1);
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction('records', 'readwrite');
          const store = tx.objectStore('records');
          const getReq = store.get(target.id);
          getReq.onsuccess = () => {
            const rec = getReq.result;
            const ct = new Uint8Array(rec.ct);
            ct[ct.length - 1] = ct[ct.length - 1] ^ 0xFF;
            rec.ct = ct.buffer;
            store.put(rec);
          };
          tx.oncomplete = resolve;
          tx.onerror = () => reject(tx.error);
        };
        req.onerror = () => reject(req.error);
      });
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock after tampering still succeeds');
      let visible = 0;
      for (const tab of ['notes', 'photos', 'files']) {
        app.switchTab(tab);
        visible += app.document.querySelectorAll('.item-card, .photo-thumb').length;
      }
      assertEq(visible, 2, 'tampered (1-byte flipped) item rejected by AES-GCM auth, other 2 intact');
      assertEq(app.errors.length, 0, 'no runtime errors in crypto test');
    } finally { app.cleanup(); }
  });

  /* ---------- 3. 오패턴 실패 / 쿨다운 / 5회 패턴 잠금 / 침입 로그 ---------- */
  await test('3. 오패턴 거부·쿨다운(5/7/9회)·5회 연속 패턴 일시 잠금·침입 로그(점 개수만)·복구 코드 폴백', async () => {
    const app = bootApp();
    try {
      const RECOVERY = await app.setupVault(PAT);
      await app.addNote('패턴 잠금 테스트 메모', 'PATTERN_LOCK_SECRET_91d2');
      await app.lock();

      // 5회 연속 오패턴
      for (let i = 1; i <= 5; i++) {
        app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
        if (i < 5) {
          await waitFor(() => guardOf(app).pfails === i, 10000, 'pfails=' + i);
          const gg = guardOf(app);
          assertEq(gg.fails, i, 'shared fails=' + i + ' after wrong pattern ' + i);
          assertEq(gg.fails, gg.pfails, 'fails and pfails in sync at ' + i);
          assert(!gg.lockUntil || gg.lockUntil < Date.now(), 'no cooldown before 5th pattern failure');
          assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'mismatch notice at ' + i);
          assert(app.byId('lockStatus').textContent.includes('남은 기회 ' + (5 - i) + '회'), 'remaining attempts shown at ' + i);
        } else {
          await waitFor(() => guardOf(app).patternLockUntil > Date.now(), 10000, 'pattern locked after 5th failure');
        }
      }
      let g = guardOf(app);
      assertEq(g.fails, 5, '5th pattern failure counts toward shared fails (5)');
      const cd5 = g.lockUntil - Date.now();
      assert(cd5 > 25000 && cd5 <= 30000, '5th failure -> 30s cooldown (got ' + cd5 + 'ms)');
      const plock = g.patternLockUntil - Date.now();
      assert(plock > 4.5 * 60 * 1000 && plock <= 5 * 60 * 1000, '5th pattern failure locks pattern ~5 minutes (got ' + plock + 'ms)');
      assertEq(g.pfails, 0, 'pattern fail streak resets when pattern lock engages');
      assert(app.byId('patternPad').classList.contains('disabled'), 'pattern pad disabled while pattern-locked');
      assert(app.byId('lockStatus').textContent.includes('복구 코드'), 'lock status tells user recovery code can open');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'vault stays hidden after 5 wrong patterns');

      // 침입 로그: pfail 5건, 점 개수만, 패턴 값 없음
      let intr = intrusionsOf(app);
      assertEq(intr.filter(e => e.r === 'pfail').length, 5, '5 pfail entries recorded');
      for (const e of intr) {
        assertEq(Object.keys(e).sort().join(','), 'len,r,t', 'log entry contains ONLY t/len/r');
        assertEq(e.len, 4, 'pattern log stores dot count only (4)');
      }
      assert(!JSON.stringify(intr).includes('0-3-6-7') && !JSON.stringify(intr).includes('0367'), 'intrusion log never stores the wrong pattern');

      // 패턴 잠금 중 올바른 패턴도 차단 (패드 비활성)
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await sleep(250);
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'pattern blocked during pattern lock');
      assertEq(guardOf(app).fails, 5, 'blocked pattern attempt does not change fail count');

      // 쿨다운만 만료(패턴 잠금 유지) → 여전히 차단 + 복구 코드 안내
      clearCooldownOnly(app);
      await sleep(300);
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await sleep(300);
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'correct pattern blocked while pattern lock active');
      assertEq(guardOf(app).fails, 5, 'blocked pattern during pattern lock does not increment fails');
      assert(app.byId('patternPad').classList.contains('disabled'), 'pattern pad stays disabled during pattern lock');
      assert(app.byId('lockStatus').textContent.includes('복구 코드'), 'lock screen points to recovery code fallback');

      // 복구 코드로 폴백 → 잠금 해제 + 카운터 초기화 + 보안 탭 자동 선택
      app.clickEl(app.byId('forgotBtn'));
      await recoverySubmitOpenModal(app, RECOVERY);
      assert(app.byId('lockScreen').classList.contains('hidden'), 'lock screen closed after recovery unlock');
      g = guardOf(app);
      assertEq(g.fails, 0, 'recovery unlock resets shared fails');
      assertEq(g.pfails, 0, 'recovery unlock resets pfails');
      assertEq(g.patternLockUntil, 0, 'recovery unlock lifts pattern lock');
      assertEq(app.document.querySelector('.vault-tab.active').getAttribute('data-tab'), 'security', 'recovery unlock opens security tab first');
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('패턴 잠금 테스트 메모'), 'vault decrypted via recovery code');

      // 자폭 OFF 상태에서 10회 실패: 데이터 유지, 임계값 쿨다운(5/7/9회 = 30/120/600초)
      await app.lock();
      const cdExpect = { 5: 30, 6: 30, 7: 120, 8: 120, 9: 600 };
      for (let i = 1; i <= 9; i++) {
        if (guardOf(app).lockUntil > Date.now() || guardOf(app).patternLockUntil > Date.now()) { clearLockout(app); await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 3000, 'pad enabled after lockout clear'); }
        app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
        await waitFor(() => guardOf(app).fails === i, 10000, 'threshold loop fails=' + i);
        const gg = guardOf(app);
        if (i >= 5) {
          const ms = gg.lockUntil - Date.now();
          const want = cdExpect[i] * 1000;
          assert(ms > want - 8000 && ms <= want, i + 'th failure cooldown = ' + cdExpect[i] + 's (got ' + ms + 'ms)');
        } else {
          assert(!gg.lockUntil || gg.lockUntil < Date.now(), 'no cooldown for failure ' + i);
        }
      }
      // 10회째: 자폭 옵션 OFF(기본) → 데이터 유지
      clearLockout(app);
      await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 3000, 'pad enabled for 10th attempt');
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      await waitFor(() => guardOf(app).fails === 10, 10000, 'fails=10');
      assertEq(headersOf(app).length, 2, '10th failure with auto-wipe OFF keeps headers');
      assert((await app.dumpStorage()).idb.length > 0, 'auto-wipe OFF keeps encrypted items');
      assertEq(app.errors.length, 0, 'no runtime errors in wrong-pattern test');
    } finally { app.cleanup(); }
  });

  await test('3b. 연속 10회 실패 자동 소거 옵션 ON → 헤더·암호문·로그 완전 삭제 후 최초 설정 화면', async () => {
    const app = bootApp();
    try {
      await app.setupVault(PAT);
      await app.addNote('소거 대상 메모', 'WIPE_ME_12345');
      app.switchTab('security');
      await waitFor(() => app.byId('wipeToggle'), 3000, 'wipe toggle');
      app.byId('wipeToggle').checked = true;
      app.byId('wipeToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await waitFor(() => optOf(app) && optOf(app).wipeReal === true, 5000, 'wipe option persisted while locked');
      assertEq(Object.keys(optOf(app)).sort().join(','), 'wipeReal', 'opt holds wipeReal only');
      assertEq(app.byId('wipeToggle').checked, true, 'toggle checked');
      await app.lock();
      for (let f = 1; f <= 9; f++) {
        if (guardOf(app).lockUntil > Date.now() || guardOf(app).patternLockUntil > Date.now()) { clearLockout(app); await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 3000, 'wipe pad enabled'); }
        app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
        await waitFor(() => guardOf(app).fails === f, 10000, 'wipe fails=' + f);
        assert(headersOf(app).length === 2, 'data kept before 10th failure (fails=' + f + ')');
      }
      if (guardOf(app).lockUntil > Date.now() || guardOf(app).patternLockUntil > Date.now()) clearLockout(app);
      await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 3000, 'wipe pad enabled 2');
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') === null, 12000, 'headers wiped after 10th failure');
      assertEq(app.window.localStorage.getItem('av_guard'), null, 'guard wiped');
      assertEq(app.window.localStorage.getItem('av_intr'), null, 'intrusion log wiped');
      assertEq(app.window.localStorage.getItem('av_opt'), null, 'opt wiped');
      assertEq(app.window.localStorage.getItem('av_ptn'), null, 'pattern count wiped');
      const dump = await app.dumpStorage();
      assertEq(dump.idb.length, 0, 'all encrypted IDB records wiped');
      assertEq(Object.keys(dump.local).length, 0, 'localStorage empty after auto-wipe');
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen after auto-wipe');
      assert(!app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'lock/vault screens hidden after auto-wipe');
      assert(app.toastText().includes('삭제'), 'wipe toast shown');
      assertEq(app.errors.length, 0, 'no runtime errors in auto-wipe test');
    } finally { app.cleanup(); }
  });

  /* ---------- 4. 복구 코드 (열기 · 재발급) ---------- */
  await test('4. 복구 코드 열기·오류 거부·재발급(기존 코드 즉시 무효화·복사·1회 표시)', async () => {
    const app = bootApp({ clipboard: true });
    try {
      const RECOVERY = await app.setupVault(PAT);
      await app.addNote('복구 코드 테스트 메모', 'RECOVERY_SECRET_42ab');
      await app.lock();

      // 잘못된 복구 코드 거부 + 침입 로그 (recovery)
      assertEq(app.byId('lockScreen').classList.contains('hidden'), false, 'lock screen visible');
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery modal');
      assert(await recoveryExpectFail(app, 'AAAA-BBBB-CCCC-DDDD'), 'wrong recovery code rejected');
      const intr = intrusionsOf(app);
      assertEq(intr[intr.length - 1].r, 'recovery', 'wrong recovery attempt logged as recovery');
      assertEq(Object.keys(intr[intr.length - 1]).sort().join(','), 'len,r,t', 'recovery log entry has only t/len/r');

      // 올바른 복구 코드 → 금고 열림 + 보안 탭
      await recoverySubmitOpenModal(app, RECOVERY);
      assert(app.toastText().includes('복구 코드로 금고를 열었습니다'), 'recovery unlock toast');
      assertEq(app.document.querySelector('.vault-tab.active').getAttribute('data-tab'), 'security', 'security tab active after recovery unlock');
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('복구 코드 테스트 메모'), 'recovery opened real vault with note');

      // 재발급: 새 코드 표시 → 복사 → 체크 후 확인
      app.switchTab('security');
      await waitFor(() => app.byId('recoveryReissueBtn'), 3000, 'reissue button');
      app.clickEl(app.byId('recoveryReissueBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reissue confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.byId('recoveryReissueCode'), 20000, 'new recovery code modal');
      const NEW_CODE = app.byId('recoveryReissueCode').textContent.trim();
      assert(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(NEW_CODE), 'new recovery code format');
      assert(NEW_CODE !== RECOVERY, 'reissued code differs from old code');
      app.clickEl(app.byId('recoveryReissueCopyBtn'));
      await waitFor(() => app.window.__copied.includes(NEW_CODE), 3000, 'reissue code copied');
      assertEq(app.byId('recoveryReissueDoneBtn').disabled, true, 'reissue done disabled until ack');
      app.byId('recoveryReissueAck').checked = true;
      app.byId('recoveryReissueAck').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      app.clickEl(app.byId('recoveryReissueDoneBtn'));
      await waitFor(() => !app.byId('recoveryReissueCode'), 3000, 'reissue modal closed');
      assertEq(headersOf(app).length, 2, 'reissue replaces recovery header in place (still 2 headers)');

      // 독립 검증: 옛 코드는 어떤 헤더도 못 열고, 새 코드는 같은 DEK를 래핑
      assertEq(await cryptoMapForSecret(app, normalizeCode(RECOVERY)), null, 'old recovery code no longer decrypts any header');
      const newRecMap = await cryptoMapForSecret(app, normalizeCode(NEW_CODE));
      const patMap = await cryptoMapForSecret(app, PAT_STR);
      assert(!!newRecMap, 'new recovery code decrypts its header');
      assertEq(newRecMap.meta.type, 'recovery', 'new code header type = recovery');
      assertEq(newRecMap.meta.dek, patMap.meta.dek, 'new recovery header wraps the same DEK as pattern header');
      assert(newRecMap.headers[newRecMap.slot].salt !== newRecMap.headers[patMap.slot].salt, 'new recovery header has its own random salt');

      // 잠금 → 옛 코드 거부, 새 코드 성공
      await app.lock();
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery modal 2');
      assert(await recoveryExpectFail(app, RECOVERY), 'old recovery code rejected after reissue');
      await recoverySubmitOpenModal(app, NEW_CODE);
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('복구 코드 테스트 메모'), 'new recovery code opens vault');
      assertEq(app.errors.length, 0, 'no runtime errors in recovery test');
    } finally { app.cleanup(); }
  });

  /* ---------- 5. 자동 잠금 ---------- */
  await test('5. 백그라운드 전환(visibilitychange)·유휴 타임아웃·pagehide 자동 잠금 및 키 폐기', async () => {
    // 복구 코드 표시 중 백그라운드 전환 → 키 폐기 + 잠금 화면
    {
      const app = bootApp();
      try {
        await app.setupVault(PAT, { stopAtReveal: true });
        assert(app.isVisible('revealScreen'), 'reveal screen open');
        Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => true });
        app.document.dispatchEvent(new app.window.Event('visibilitychange'));
        await waitFor(() => app.isVisible('lockScreen'), 3000, 'reveal screen background -> lock screen');
        assert(!app.isVisible('revealScreen') && !app.isVisible('vaultScreen'), 'reveal/vault hidden after background lock');
        assertEq(app.byId('recoveryRevealCode').textContent, '', 'recovery code cleared from DOM on lock');
        Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => false });
        app.document.dispatchEvent(new app.window.Event('visibilitychange'));
        assertEq(await app.unlockWithPattern(PAT), true, 'vault opens with pattern after reveal-interrupted setup');
        assertEq(app.errors.length, 0, 'no errors in reveal-background lock test');
      } finally { app.cleanup(); }
    }

    const app = bootApp();
    try {
      await app.setupVault(PAT);
      await app.addNote('자동잠금 메모', 'AUTOLOCK_SECRET_555');
      // 상세 모달을 열어 둔 상태에서 백그라운드 전환
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'detail modal open');
      Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => true });
      app.document.dispatchEvent(new app.window.Event('visibilitychange'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'visibilitychange(hidden) locks vault');
      assert(!app.isVisible('vaultScreen'), 'vault hidden after background');
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'decrypted DOM wiped from vaultMain');
      assert(app.byId('modalRoot').classList.contains('hidden'), 'open detail modal closed & wiped on lock');
      assertEq(app.byId('modalRoot').childNodes.length, 0, 'modal DOM wipe');
      Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => false });
      app.document.dispatchEvent(new app.window.Event('visibilitychange'));
      assert(app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'still on lock screen after visible again');
      assertEq(await app.unlockWithPattern(PAT), true, 're-unlock works after visibility auto-lock');
      await app.lock();

      // 유휴 타임아웃: 30초 설정 후 시간 경과 시뮬레이션
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for idle test');
      app.switchTab('security');
      await waitFor(() => app.byId('idleSelect'), 3000, 'idle select');
      app.byId('idleSelect').value = '30';
      app.byId('idleSelect').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await sleep(300);
      const realNow = Date.now.bind(Date);
      const offset = 31000;
      app.window.Date.now = () => realNow() + offset;
      await waitFor(() => app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 4000, 'idle timeout lock');
      app.window.Date.now = realNow;
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'decrypted DOM wiped on idle lock');

      // pagehide
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for pagehide test');
      app.window.dispatchEvent(new app.window.Event('pagehide'));
      assert(app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'pagehide locks to lock screen');
      // 데이터는 그대로 (키만 폐기)
      assertEq(await app.unlockWithPattern(PAT), true, 'data intact after multiple auto-locks');
      assert(app.byId('vaultMain').textContent.includes('자동잠금 메모'), 'note still decryptable after locks');
      assertEq(app.errors.length, 0, 'no runtime errors in auto-lock test');
    } finally { app.cleanup(); }
  });

  /* ---------- 6. XSS ---------- */
  await test('6. XSS 페이로드 무해화 (메모·파일명·파일내용·사진파일명)', async () => {
    const app = bootApp();
    try {
      await app.setupVault(PAT);
      const XSS_TITLE = '<img src=x onerror="window.__xssA=1">';
      const XSS_BODY = '<script>window.__xssB=1</script>\n<svg onload="window.__xssC=1"></svg>\n<b onmouseover="window.__xssD=1">bold?</b>';
      await app.addNote(XSS_TITLE, XSS_BODY);
      assertEq(app.document.querySelector('.item-title').textContent, XSS_TITLE, 'malicious note title rendered as literal text');
      assertEq(app.document.querySelectorAll('#vaultMain script, #vaultMain svg, #vaultMain b, #vaultMain img').length, 0, 'no script/svg/b/img element injected by note title');
      assertEq(app.window.__xssA, undefined, 'window.__xssA not set');
      // 상세 모달
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'note detail');
      assertEq(app.document.querySelector('.detail-body').textContent, XSS_BODY, 'malicious note body rendered as literal text');
      assertEq(app.document.querySelectorAll('#modalRoot script, #modalRoot svg, #modalRoot b, #modalRoot img').length, 0, 'no injected elements in note detail modal');
      assertEq(app.window.__xssB, undefined, 'window.__xssB not set');
      assertEq(app.window.__xssC, undefined, 'window.__xssC not set');
      app.clickEl(app.byId('detailCloseBtn'));

      // 악성 파일명 + 악성 파일 내용
      const XSS_FILE_NAME = '<img src=x onerror="window.__xssE=1">.txt';
      const XSS_CONTENT = '<script>window.__xssF=1</script><img src=x onerror="window.__xssG=1">';
      await app.addFile(app.makeFile(XSS_FILE_NAME, 'text/plain', XSS_CONTENT));
      var listText = app.byId('vaultMain').textContent;
      assert(listText.includes('onerror=_window.__xssE=1__'), 'sanitized filename shown as plain text in list');
      assert(!listText.includes('<img') && !listText.includes('"><'), 'raw angle brackets/quotes stripped from filename');
      assertEq(app.document.querySelectorAll('#vaultMain img, #vaultMain script').length, 0, 'no element injected by filename');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('fileTextPreview'), 3000, 'xss file detail');
      assertEq(app.byId('fileTextPreview').textContent, XSS_CONTENT, 'malicious text file content displayed literally (textContent)');
      assertEq(app.document.querySelectorAll('#modalRoot img, #modalRoot script').length, 0, 'no element injected by file content');
      assertEq(app.window.__xssF, undefined, 'window.__xssF not set');
      assertEq(app.window.__xssG, undefined, 'window.__xssG not set');
      app.clickEl(app.byId('detailCloseBtn'));

      // 악성 사진 파일명
      const XSS_PHOTO = '<svg onload="window.__xssH=1">.png';
      await app.addPhoto(app.makeFile(XSS_PHOTO, 'image/png', makeTinyPng()));
      assertEq(app.document.querySelector('.photo-thumb img').getAttribute('alt'), '_svg onload=_window.__xssH=1__.png', 'photo filename sanitized and rendered literally in alt');
      assertEq(app.document.querySelectorAll('#vaultMain svg').length, 0, 'no svg element injected via photo name');
      assertEq(app.window.__xssH, undefined, 'window.__xssH not set');
      assertEq(app.dialogs.length, 0, 'no alert/confirm/prompt dialog triggered');
      assertEq(app.window.__xssE, undefined, 'window.__xssE not set');

      // 정적 검사: innerHTML/eval/new Function/document.write 사용 0건
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      assertEq((html.match(/innerHTML/g) || []).length, 0, 'static: innerHTML occurrences = 0');
      assertEq((html.match(/\beval\s*\(/g) || []).length, 0, 'static: eval( occurrences = 0');
      assertEq((html.match(/new\s+Function/g) || []).length, 0, 'static: new Function occurrences = 0');
      assertEq((html.match(/document\.write/g) || []).length, 0, 'static: document.write occurrences = 0');
      assertEq(app.errors.length, 0, 'no runtime errors in XSS test');
    } finally { app.cleanup(); }
  });

  /* ---------- 7. 암호화 백업 ---------- */
  await test('7. 암호화 백업(.aegisvault) 내보내기 → 초기화 → 최초 설정 화면에서 가져오기 복원', async () => {
    const app = bootApp();
    try {
      const RECOVERY = await app.setupVault(PAT);
      const BACKUP_BODY = 'BACKUP_SECRET_BODY_zzz999';
      await app.addNote('백업 테스트 메모', BACKUP_BODY);
      await app.addPhoto(app.makeFile('backup-photo.png', 'image/png', makeTinyPng()));
      await app.addFile(app.makeFile('backup-doc.txt', 'text/plain', 'BACKUP_FILE_CONTENT_424242'));
      app.switchTab('security');
      await waitFor(() => app.byId('exportBackupBtn'), 3000, 'export button');

      // export
      const dlBefore = app.getDownloads().length;
      app.clickEl(app.byId('exportBackupBtn'));
      await waitFor(() => app.getDownloads().length > dlBefore, 5000, 'download triggered');
      const dl = app.getDownloads()[app.getDownloads().length - 1];
      assert(/^aegis-vault-\d{8}-\d{4}\.aegisvault$/.test(dl.download), 'backup filename pattern (*.aegisvault) got ' + dl.download);
      const blob = app.getBlobForUrl(dl.href);
      const backupText = await app.readBlob(blob);
      let bundle;
      try { bundle = JSON.parse(backupText); } catch (e) { bundle = null; }
      assert(!!bundle, 'backup file is valid JSON');
      assertEq(bundle.format, 'aegisvault', 'backup format');
      assertEq(bundle.version, 1, 'backup version');
      assertEq(bundle.kdf, 'PBKDF2-HMAC-SHA256', 'backup kdf metadata');
      assertEq(bundle.iterations, 310000, 'backup iterations 310,000');
      assertEq(bundle.headers.length, 2, 'backup carries 2 opaque headers (pattern/recovery)');
      assertEq(bundle.items.length, 4, 'backup carries 4 encrypted records (settings + note + photo + file)');
      assertEq(bundle.patternCount, 1, 'backup carries patternCount metadata');
      assertEq(Object.keys(bundle.headers[0]).sort().join(','), 'ct,it,iv,kdf,salt', 'header fields = ct/it/iv/kdf/salt only');
      assertEq(Object.keys(bundle.items[0]).sort().join(','), 'ct,id,iv', 'item fields = id/iv/ct only');
      for (const secret of [BACKUP_BODY, '백업 테스트 메모', 'backup-photo.png', 'backup-doc.txt', 'BACKUP_FILE_CONTENT_424242', PAT_STR, RECOVERY, normalizeCode(RECOVERY)]) {
        assert(!backupText.includes(secret), 'backup file contains NO plaintext: ' + secret);
      }

      // 초기화 (reset)
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'confirm reset modal');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.isVisible('setupScreen'), 8000, 'setup screen after reset');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'reset removed headers');
      assertEq(app.window.localStorage.getItem('av_ptn'), null, 'reset removed pattern count');
      assertEq((await app.dumpStorage()).idb.length, 0, 'reset cleared IDB');
      assert(!app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'lock/vault hidden after reset');

      // 잘못된 백업 파일 거부 (최초 설정 화면의 백업 가져오기 버튼)
      app.clickEl(app.byId('setupRestoreBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'restore picker');
      app.setPickerFile(app.makeFile('bad.aegisvault', 'application/json', '{"format":"evil","version":1,"headers":[]}'));
      await waitFor(() => app.toastText().includes('유효한'), 4000, 'invalid backup rejected');
      assert(app.isVisible('setupScreen'), 'still on setup screen after invalid backup');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'invalid backup did not write headers');

      // 올바른 백업 가져오기 → 잠금 화면 → 패턴으로 열기 → 데이터 복원 확인
      app.clickEl(app.byId('setupRestoreBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'restore picker 2');
      app.setPickerFile(app.makeFile('aegis-backup.aegisvault', 'application/json', backupText));
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') && JSON.parse(app.window.localStorage.getItem('av_hdrs')).list.length === 2, 8000, 'headers restored');
      await waitFor(() => app.isVisible('lockScreen'), 6000, 'lock screen after import');
      assert(!app.isVisible('setupScreen'), 'setup screen hidden after valid import');
      assertEq(ptnOf(app).count, 1, 'pattern count restored from backup');
      await waitFor(async () => (await app.dumpStorage()).idb.length === 4, 8000, 'items restored');
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock restored vault with original pattern');
      await waitFor(() => app.byId('vaultMain').textContent.includes('백업 테스트 메모'), 4000, 'restored note list');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'restored note detail');
      assertEq(app.document.querySelector('.detail-body').textContent, BACKUP_BODY, 'restored note body matches');
      app.clickEl(app.byId('detailCloseBtn'));
      app.switchTab('photos');
      await waitFor(() => app.document.querySelectorAll('.photo-thumb').length === 1, 3000, 'restored photo');
      app.switchTab('files');
      await waitFor(() => app.document.querySelectorAll('.item-card').length === 1, 3000, 'restored file');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('fileTextPreview'), 3000, 'restored file preview');
      assertEq(app.byId('fileTextPreview').textContent, 'BACKUP_FILE_CONTENT_424242', 'restored file content matches');
      app.clickEl(app.byId('detailCloseBtn'));
      assertEq(app.errors.length, 0, 'no runtime errors in backup test');
    } finally { app.cleanup(); }
  });

  /* ---------- 8. APK · Android 정적 검증 ---------- */
  await test('8. Android FLAG_SECURE·하드웨어 가속·미디어 재생 설정·APK 서명(v1+v2)·패키지/버전(LockOn v1.0.3, versionCode 4)·내장 자산 해시 일치', async () => {
    const mainJava = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/java/com/aegisvault/app/MainActivity.java'), 'utf8');
    assert(mainJava.includes('WindowManager.LayoutParams.FLAG_SECURE'), 'MainActivity.java references FLAG_SECURE');
    assert(/getWindow\(\)\.setFlags\(\s*WindowManager\.LayoutParams\.FLAG_SECURE,\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*\)/.test(mainJava), 'MainActivity applies FLAG_SECURE in setFlags');
    assert(mainJava.includes('protected void onCreate') || mainJava.includes('public void onCreate') || mainJava.includes('void onCreate'), 'FLAG_SECURE applied in onCreate');
    assert(mainJava.includes('public void onResume'), 'FLAG_SECURE re-applied onResume');
    assert((mainJava.match(/applySecureWindow\(\)/g) || []).length >= 2, 'FLAG_SECURE helper invoked from onCreate and onResume');
    assert(mainJava.includes('setMediaPlaybackRequiresUserGesture(false)'), 'MainActivity disables mediaPlaybackRequiresUserGesture for door video');
    assert((mainJava.match(/applyMediaPlaybackSettings\(\)/g) || []).length >= 2, 'media playback settings applied in onCreate and onResume');
    const manifest = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/AndroidManifest.xml'), 'utf8');
    assert(manifest.includes('android:allowBackup="false"'), 'Manifest disables adb/cloud backup');
    assert(manifest.includes('android:hardwareAccelerated="true"'), 'Manifest enables hardware acceleration for fullscreen video');
    assert(!manifest.includes('android.permission.INTERNET'), 'Manifest requests NO INTERNET permission (fully offline)');
    const strings = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values/strings.xml'), 'utf8');
    assert(strings.includes('<string name="app_name">락온</string>'), 'launcher app_name = 락온 (LockOn)');
    assert(strings.includes('<string name="title_activity_main">락온</string>'), 'activity label = 락온');
    const gradle = fs.readFileSync(path.join(PROJECT, 'android/app/build.gradle'), 'utf8');
    assert(gradle.includes('applicationId "com.aegisvault.app"'), 'applicationId com.aegisvault.app (unchanged)');
    assert(gradle.includes('versionName "1.0.3"'), 'gradle versionName 1.0.3');
    assert(gradle.includes('versionCode 4'), 'gradle versionCode 4');
    const capCfg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'capacitor.config.json'), 'utf8'));
    assertEq(capCfg.appId, 'com.aegisvault.app', 'capacitor appId');
    assertEq(capCfg.appName, '락온', 'capacitor appName 락온');
    assertEq(capCfg.webDir, 'www', 'capacitor webDir');
    const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'package.json'), 'utf8'));
    assertEq(pkg.version, '1.0.3', 'package.json version = 1.0.3');

    // HTML 정적 보안 검사 (외부 의존성 0)
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(!/https?:\/\//.test(html), 'index.html has ZERO external http(s) URLs (no CDN)');
    assert(html.includes("default-src 'none'"), 'strict CSP meta present (default-src none)');
    assert(html.includes("connect-src 'none'"), 'CSP blocks network connections');
    assert(html.includes("object-src 'none'"), 'CSP blocks plugins/objects');
    assert(html.includes('PBKDF2') && html.includes('310000') && html.includes('AES-GCM'), 'PBKDF2 310,000 + AES-GCM in code');
    assert(!/<script[^>]+src=/i.test(html), 'no external script src');

    // APK checks
    const apkPath = path.join(PROJECT, 'apk/lockon-v1.0.3.apk');
    assert(fs.existsSync(apkPath), 'APK exists at project apk/ path: ' + apkPath);
    const dlApk = '/workspace/downloads/락온-LockOn-테스트-v1.0.3.apk';
    assert(fs.existsSync(dlApk), 'APK exists at downloads path');
    const sha = (p) => cp.execSync('sha256sum "' + p + '"').toString().split(' ')[0];
    assertEq(sha(apkPath), sha(dlApk), 'project APK and downloads APK are byte-identical');
    const bt = path.join('/workspace/.toolchain/android-sdk/build-tools/34.0.0');
    const envJ = Object.assign({}, process.env, { JAVA_HOME: '/workspace/.toolchain/jdk', PATH: '/workspace/.toolchain/jdk/bin:' + process.env.PATH });
    const verify = cp.execSync(path.join(bt, 'apksigner') + ' verify --verbose --print-certs "' + apkPath + '" 2>&1', { env: envJ }).toString();
    assert(verify.includes('Verifies'), 'apksigner verify: Verifies');
    assert(/Verified using v1 scheme \(JAR signing\): true/.test(verify) && /Verified using v2 scheme \(APK Signature Scheme v2\): true/.test(verify), 'APK signed with both v1 and v2 schemes');
    assert(verify.toLowerCase().includes('signer #1 certificate sha-256 digest: b071b6ef5e41e713e747bf593e652c0caf6993b83c170977b86bfae5c0b8a285'), 'APK signer cert SHA-256 matches the existing keystore (overwrite install)');
    const badging = cp.execSync(path.join(bt, 'aapt') + ' dump badging "' + apkPath + '" 2>&1', { env: envJ }).toString();
    assert(badging.includes("package: name='com.aegisvault.app' versionCode='4' versionName='1.0.3'"), 'aapt badging package/version correct (versionCode 4, versionName 1.0.3)');
    assert(badging.includes("application-label:'락온'"), "aapt badging application-label = '락온'");
    assert(!badging.includes("uses-permission: name='android.permission.INTERNET'"), 'APK requests no INTERNET permission');
    // embedded index.html hash vs www/index.html
    const wwwHash = sha(HTML_PATH);
    const py = 'import zipfile,hashlib; z=zipfile.ZipFile(' + JSON.stringify(apkPath) + '); d=z.read("assets/public/index.html"); print(hashlib.sha256(d).hexdigest(), len(d))';
    const embeddedOut = cp.execFileSync('python3', ['-c', py]).toString().trim().split(' ');
    assertEq(embeddedOut[0], wwwHash, 'APK assets/public/index.html SHA-256 == www/index.html');
    assertEq(parseInt(embeddedOut[1], 10), fs.statSync(HTML_PATH).size, 'APK embedded index.html size matches www/index.html');
    // v1.0.3 미디어·로고 자산이 APK에도 번들되어 www/와 일치하는지 확인
    for (const asset of ['lockon-logo.png', 'vault-door-closed.png', 'vault-door-open.mp4', 'vault-door-open-anim.webp']) {
      const pyA = 'import zipfile,hashlib; z=zipfile.ZipFile(' + JSON.stringify(apkPath) + '); d=z.read("assets/public/' + asset + '"); print(hashlib.sha256(d).hexdigest(), len(d))';
      const outA = cp.execFileSync('python3', ['-c', pyA]).toString().trim().split(' ');
      assertEq(outA[0], sha(path.join(PROJECT, 'www', asset)), 'APK assets/public/' + asset + ' SHA-256 == www/' + asset);
      assertEq(parseInt(outA[1], 10), fs.statSync(path.join(PROJECT, 'www', asset)).size, 'APK embedded ' + asset + ' size matches www');
    }
  });

  /* ---------- 9. 보안 탭 정리 · 패턴 변경 · 패턴 선 숨기기 ---------- */
  await test('9. 보안 탭 정리(패턴 변경·선 숨기기·복구 코드 재발급·자동 잠금·자폭), 패턴 변경 후 옛 패턴 무효화', async () => {
    const app = bootApp();
    try {
      const RECOVERY = await app.setupVault(PAT);
      await app.addNote('패턴 변경 테스트 메모', 'PATTERN_CHANGE_SECRET_77a1');
      app.switchTab('security');
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'security tab rendered');

      const secText = app.byId('vaultMain').textContent;
      for (const want of ['패턴 변경', '패턴 선 숨기기', '복구 코드 재발급', '유휴 자동 잠금', '연속 10회 실패 시 자동 소거', '백업 내보내기', '모든 금고 데이터 삭제', '침입 시도 로그']) {
        assert(secText.includes(want), 'security tab contains: ' + want);
      }
      for (const gone of ['마스터 PIN', '비밀 수식', '미끼', 'PIN 변경', '미끼 금고']) {
        assert(!secText.includes(gone), 'security tab no longer contains: ' + gone);
      }
      assertEq(app.byId('pinNew'), null, 'master PIN change form removed');
      assertEq(app.byId('triggerInput'), null, 'secret formula trigger form removed');
      assertEq(app.byId('decoyPin'), null, 'decoy PIN form removed');
      assertEq(app.byId('decoyCreateBtn'), null, 'decoy create button removed');

      // 패턴 선 숨기기 토글 (av_ui)
      assertEq(app.byId('hideLineToggle').checked, false, 'hide-line toggle default off');
      app.byId('hideLineToggle').checked = true;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(uiPrefOf(app).hidePatternLine, true, 'hide-line option persisted ON');
      app.byId('hideLineToggle').checked = false;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(app.window.localStorage.getItem('av_ui'), null, 'hide-line option OFF clears preference');

      // 패턴 변경: 2회 그려 교체 (헤더 수 유지)
      assertEq(headersOf(app).length, 2, 'headers = pattern + recovery before change');
      app.clickEl(app.byId('patternChangeBtn'));
      await waitFor(() => app.byId('patternCancelBtn') && app.byId('patternSetupPad'), 3000, 'pattern change pad');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'change confirm stage');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternChangeBtn'), 15000, 'pattern changed');
      assertEq(headersOf(app).length, 2, 'pattern change replaces header in place (still 2 headers)');
      assertEq(ptnOf(app).count, 1, 'pattern count stays 1');
      assertEq(await cryptoMapForSecret(app, PAT_STR), null, 'old pattern no longer decrypts any header');
      const pat2Map = await cryptoMapForSecret(app, PAT2_STR);
      assert(!!pat2Map && pat2Map.meta.type === 'pattern', 'new pattern decrypts its header');
      assertEq(pat2Map.meta.kindId, 'real', 'new pattern header kindId = real');

      // 잠금 → 옛 패턴 거부 → 새 패턴 성공
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => guardOf(app).pfails === 1, 10000, 'old pattern rejected after change');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'old pattern no longer unlocks');
      assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'mismatch notice after old pattern');
      assertEq(await app.unlockWithPattern(PAT2), true, 'new pattern unlocks after change');
      assert(app.byId('vaultMain').textContent.includes('패턴 변경 테스트 메모') || (app.switchTab('notes'), app.byId('vaultMain').textContent.includes('패턴 변경 테스트 메모')), 'data intact after pattern change');

      // 패턴 변경 후에도 복구 코드는 그대로 유효
      await app.lock();
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery modal after change');
      await recoverySubmitOpenModal(app, RECOVERY);
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('패턴 변경 테스트 메모'), 'recovery code still opens vault after pattern change');
      assertEq(app.errors.length, 0, 'no runtime errors in pattern change test');
    } finally { app.cleanup(); }
  });

  /* ---------- 10. 5회 실패 → 복구 코드 폴백 → 새 패턴 재설정 ---------- */
  await test('10. 패턴 5회 연속 실패 일시 잠금 → 복구 코드 폴백 → 보안 탭에서 새 패턴 재설정 → 새 패턴으로 잠금 해제', async () => {
    const app = bootApp();
    try {
      const RECOVERY = await app.setupVault(PAT);
      await app.addNote('복구 후 재설정 메모', 'RESET_AFTER_LOCKOUT_555');
      await app.lock();
      for (let i = 1; i <= 5; i++) {
        app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
        if (i < 5) await waitFor(() => guardOf(app).pfails === i, 10000, 'pfails=' + i);
        else await waitFor(() => guardOf(app).patternLockUntil > Date.now(), 10000, 'pattern locked');
      }
      assert(app.byId('patternPad').classList.contains('disabled'), 'pad disabled during 5-min pattern lock');
      assert(app.byId('lockStatus').textContent.includes('복구 코드'), 'lockout notice mentions recovery code');

      // 잠금 중 잘못된 복구 코드 → 거부, 잠금 유지
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery modal');
      assert(await recoveryExpectFail(app, 'AAAA-BBBB-CCCC-DDDD'), 'wrong recovery code rejected during lockout');
      assert(guardOf(app).patternLockUntil > Date.now(), 'pattern lock stays active after wrong recovery code');

      // 올바른 복구 코드 → 금고 열림 + 보안 탭 자동 선택
      await recoverySubmitOpenModal(app, RECOVERY);
      assertEq(guardOf(app).patternLockUntil, 0, 'recovery code lifts the pattern lock');
      assertEq(app.document.querySelector('.vault-tab.active').getAttribute('data-tab'), 'security', 'security tab auto-selected after recovery unlock');

      // 보안 탭에서 새 패턴 재설정 (2회 확인)
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'pattern change button in security tab');
      app.clickEl(app.byId('patternChangeBtn'));
      await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern setup pad for reset');
      app.drawPattern(PAT3, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'reset confirm stage');
      app.drawPattern(PAT3, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternChangeBtn'), 15000, 'pattern reset saved');
      assertEq(headersOf(app).length, 2, 'pattern reset replaces header (still 2 headers)');

      // 잠금 → 옛 패턴 거부 → 새 패턴으로 열기
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => guardOf(app).pfails === 1, 10000, 'old pattern rejected after reset');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'old pattern blocked after reset');
      assertEq(await app.unlockWithPattern(PAT3), true, 'new pattern unlocks after recovery reset');
      assert(app.byId('vaultMain').textContent.includes('복구 후 재설정 메모'), 'note decrypted after new-pattern unlock');
      assertEq(guardOf(app).fails, 0, 'successful unlock resets counters');
      assertEq(app.errors.length, 0, 'no runtime errors in lockout-recovery-reset test');
    } finally { app.cleanup(); }
  });

  /* ---------- 11a. v1.0.1 레거시 호환 + 레거시 위장(decoy) 데이터 무시 ---------- */
  await test('11a. v1.0.1 금고(패턴·PIN·위장 금고 포함) 호환: 위장 패턴/PIN 무시, 실제 패턴으로만 실제 금고 열림', async () => {
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show 2385a72:www/index.html').toString();
    assert(legacyHtml.includes('<meta name="app-version" content="1.0.1">'), 'legacy fixture is the real v1.0.1 HTML');
    const REAL_TITLE = 'v1.0.1 실제 금고 메모';
    const REAL_BODY = 'LEGACY_REAL_SECRET_5a6b';
    const DECOY_PIN = '739251';
    let oldDump;
    let oldApp;
    try {
      oldApp = bootApp({ html: legacyHtml });
      await oldApp.createLegacyVaultOldHtml(oldApp, PIN);
      await oldApp.addNote(REAL_TITLE, REAL_BODY);

      // v1.0.1에서 위장 금고(PIN) 생성
      oldApp.switchTab('security');
      await waitFor(() => oldApp.byId('decoyPin'), 4000, 'legacy decoy form');
      oldApp.setValue(oldApp.byId('decoyPin'), DECOY_PIN);
      oldApp.setValue(oldApp.byId('decoyPin2'), DECOY_PIN);
      oldApp.clickEl(oldApp.byId('decoyCreateBtn'));
      await waitFor(() => headersOf(oldApp).length === 3, 15000, 'legacy decoy PIN header created');

      // v1.0.1 실제 금고에 패턴 등록
      await waitFor(() => oldApp.byId('patternSetupPad'), 4000, 'legacy pattern setup pad');
      oldApp.drawPattern(PAT, { canvas: oldApp.byId('patternSetupPad') });
      await waitFor(() => oldApp.byId('patternSetupMsg').textContent.includes('한 번 더'), 4000, 'legacy pattern confirm');
      oldApp.drawPattern(PAT, { canvas: oldApp.byId('patternSetupPad') });
      await waitFor(() => oldApp.byId('patternChangeBtn'), 15000, 'legacy real pattern registered');
      assertEq(headersOf(oldApp).length, 4, 'v1.0.1 headers = pin + recovery + pattern + decoy pin (4)');
      assertEq(ptnOf(oldApp).count, 1, 'legacy pattern count 1');

      // 위장 PIN으로 위장 금고를 열어 위장 패턴도 등록
      oldApp.clickEl(oldApp.byId('lockBtn'));
      await sleep(150);
      oldCalcPin(oldApp, DECOY_PIN);
      await waitFor(() => oldApp.byId('vaultScreen') && !oldApp.byId('vaultScreen').classList.contains('hidden'), 15000, 'legacy decoy vault opens');
      await waitFor(() => oldApp.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'legacy decoy notes visible');
      oldApp.switchTab('security');
      await waitFor(() => oldApp.byId('patternSetupPad'), 4000, 'legacy decoy pattern pad');
      oldApp.drawPattern(PAT_D, { canvas: oldApp.byId('patternSetupPad') });
      await waitFor(() => oldApp.byId('patternSetupMsg').textContent.includes('한 번 더'), 4000, 'legacy decoy pattern confirm');
      oldApp.drawPattern(PAT_D, { canvas: oldApp.byId('patternSetupPad') });
      await waitFor(() => oldApp.byId('patternChangeBtn'), 15000, 'legacy decoy pattern registered');
      assertEq(headersOf(oldApp).length, 5, 'v1.0.1 headers = 5 with decoy pattern');
      assertEq(ptnOf(oldApp).count, 2, 'legacy pattern count 2 (real + decoy)');
      oldApp.clickEl(oldApp.byId('lockBtn'));
      await sleep(150);
      oldDump = await oldApp.dumpStorage();
      assertEq(oldDump.idb.length, 6, 'legacy storage has 6 encrypted records (2 real + 4 decoy)');
    } finally { if (oldApp) oldApp.cleanup(); }

    // v1.0.2 앱을 v1.0.1 저장소 그대로 부팅
    const app = bootApp({ seedLocal: oldDump.local });
    try {
      await app.seedIdb(oldDump.idb);
      await waitFor(() => app.isVisible('lockScreen'), 4000, 'v1.0.2 boots to pattern lock screen');
      assert(!app.isVisible('setupScreen'), 'no setup screen for existing v1.0.1 vault');
      assert(!app.byId('lockPatternPane').classList.contains('hidden'), 'pattern pad shown (legacy pattern exists)');
      assert(app.byId('pinPane').classList.contains('hidden'), 'legacy PIN pad not shown when a pattern exists');

      // 위장 패턴은 어떤 경우에도 열리지 않는다 (kindId=decoy 무시 → 오패턴 처리)
      app.drawPattern(PAT_D, { canvas: app.byId('patternPad') });
      await waitFor(() => guardOf(app).pfails === 1, 12000, 'decoy pattern treated as wrong pattern');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'decoy pattern NEVER opens a vault in v1.0.2');
      assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'decoy pattern shows mismatch notice');

      // 실제 패턴 → 실제 금고만 열림
      assertEq(await app.unlockWithPattern(PAT), true, 'real v1.0.1 pattern still opens the real vault');
      assert(app.byId('vaultMain').textContent.includes(REAL_TITLE), 'v1.0.1 real note decrypted');
      assert(!app.byId('vaultMain').textContent.includes('장보기 메모'), 'decoy notes never shown in real vault');
      app.switchTab('photos');
      assertEq(app.document.querySelectorAll('.photo-thumb').length, 0, 'decoy photo never shown');
      app.switchTab('files');
      assert(app.byId('vaultMain').textContent.includes('아직 저장된 파일이 없습니다'), 'decoy files never shown');
      app.switchTab('notes');
      assert(!app.byId('vaultMain').textContent.includes('장보기 메모'), 'decoy notes never listed');
      app.switchTab('security');
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'legacy vault security shows pattern change');
      const secText = app.byId('vaultMain').textContent;
      assert(!secText.includes('미끼') && !secText.includes('DURESS'), 'no decoy vault UI in v1.0.2 security tab');
      assertEq(headersOf(app).length, 5, 'legacy headers left untouched on unlock (5 opaque entries, decoy ignored)');
      assert(app.byId('vaultMain').textContent.length > 0, 'security tab rendered without crash');
      assertEq(app.window.localStorage.getItem('av_trig'), null, 'legacy trigger storage ignored/absent');
      assertEq(app.errors.length, 0, 'no runtime errors with legacy v1.0.1 storage');
    } finally { app.cleanup(); }
  });

  /* ---------- 11b. v1.0.0 레거시 PIN 금고 마이그레이션 ---------- */
  await test('11b. v1.0.0 PIN 금고 마이그레이션: 기존 비밀번호로 열기 → 패턴 등록(PIN 헤더 정리) → 패턴·복구 코드로 열기·재발급', async () => {
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show 96038a9:www/index.html').toString();
    assert(legacyHtml.includes('<meta name="app-version" content="1.0.0">'), 'legacy fixture is the real v1.0.0 HTML');
    const LEGACY_TITLE = 'v1.0.0 레거시 메모';
    const LEGACY_BODY = 'LEGACY_V100_SECRET_5a6b';
    let oldDump;
    let OLD_RECOVERY;
    {
      const oldApp = bootApp({ html: legacyHtml });
      try {
        OLD_RECOVERY = await oldApp.createLegacyVaultOldHtml(oldApp, PIN);
        await oldApp.addNote(LEGACY_TITLE, LEGACY_BODY);
        oldDump = await oldApp.dumpStorage();
        assertEq(oldDump.idb.length, 2, 'v1.0.0 vault has settings + note records');
        assertEq(JSON.parse(oldDump.local.av_hdrs).list.length, 2, 'v1.0.0 vault has pin + recovery headers');
        assert(/^[A-Z2-9]{4}-/.test(OLD_RECOVERY), 'v1.0.0 recovery code captured');
      } finally { oldApp.cleanup(); }
    }

    // v1.0.2 앱을 v1.0.0 저장소 그대로 부팅 → 패턴이 없으므로 레거시 PIN 모드
    const app = bootApp({ seedLocal: oldDump.local });
    try {
      await app.seedIdb(oldDump.idb);
      await waitFor(() => app.isVisible('lockScreen'), 4000, 'v1.0.2 boots to lock screen for legacy vault');
      assert(app.byId('lockPatternPane').classList.contains('hidden'), 'pattern pad hidden (no pattern yet in legacy vault)');
      assert(!app.byId('pinPane').classList.contains('hidden'), 'legacy PIN pad shown for PIN-only vault');
      assertEq(app.byId('lockTitle').textContent, '이전 버전 금고', 'legacy lock title');
      assert(app.byId('lockStatus').textContent.includes('기존 비밀번호'), 'legacy migration guidance shown');
      assertEq(app.byId('forgotBtn').textContent, '복구 코드로 열기', 'forgot button label in legacy mode');

      // 잘못된 기존 PIN 거부
      app.clickLockPin('111111');
      await waitFor(() => guardOf(app).fails === 1, 10000, 'legacy wrong PIN fails=1');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'wrong legacy PIN does not unlock');
      assertEq(intrusionsOf(app)[0].r, 'fail', 'legacy wrong PIN logged as fail');

      // 올바른 기존 PIN → 금고 열림
      clearCooldownOnly(app);
      app.clickLockPin(PIN);
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'legacy PIN opens vault in v1.0.2');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'v1.0.0 note decrypted by v1.0.2');
      assertEq(headersOf(app).length, 2, 'no header rewrite on legacy unlock (still 2)');

      // 보안 탭에서 패턴 등록 → 레거시 PIN 헤더 정리 + 패턴 헤더 추가
      await registerPatternViaUI(app, PAT_L);
      const hdrsAfter = headersOf(app);
      assertEq(hdrsAfter.length, 2, 'legacy PIN header removed when pattern registered (recovery + pattern = 2)');
      assertEq(ptnOf(app).count, 1, 'pattern count = 1 after legacy migration');
      const patMap = await cryptoMapForSecret(app, PAT_L_STR);
      const recMap = await cryptoMapForSecret(app, normalizeCode(OLD_RECOVERY));
      assert(!!patMap && patMap.meta.type === 'pattern', 'legacy vault pattern header decrypts with new pattern');
      assert(!!recMap && recMap.meta.type === 'recovery', 'legacy v1.0.0 recovery header still valid (same DEK)');
      assertEq(patMap.meta.dek, recMap.meta.dek, 'pattern and legacy recovery wrap the same DEK');

      // 잠금 → 이제 패턴 화면(레거시 PIN 패드 숨김) → 패턴으로 열기
      await app.lock();
      assert(!app.byId('lockPatternPane').classList.contains('hidden') && app.byId('pinPane').classList.contains('hidden'), 'after migration lock screen is pattern-only');
      assertEq(app.byId('forgotBtn').textContent, '패턴을 잊으셨나요?', 'forgot button label back to pattern wording');
      assertEq(await app.unlockWithPattern(PAT_L), true, 'migrated vault opens with new pattern');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'migrated note decrypted via pattern');

      // 잠금 → 복구 코드(레거시 것)로 열기 → recoverySalt 기록 → 재발급 → 옛 코드 무효
      await app.lock();
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery modal (legacy code)');
      await recoverySubmitOpenModal(app, OLD_RECOVERY);
      assertEq(app.document.querySelector('.vault-tab.active').getAttribute('data-tab'), 'security', 'security tab active after recovery unlock');
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'legacy recovery code opens migrated vault');
      app.switchTab('security');
      await waitFor(() => app.byId('recoveryReissueBtn'), 4000, 'reissue button (legacy)');
      app.clickEl(app.byId('recoveryReissueBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reissue confirm (legacy)');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.byId('recoveryReissueCode'), 20000, 'new recovery code modal (legacy)');
      const NEW_RECOVERY = app.byId('recoveryReissueCode').textContent.trim();
      app.byId('recoveryReissueAck').checked = true;
      app.byId('recoveryReissueAck').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      app.clickEl(app.byId('recoveryReissueDoneBtn'));
      await waitFor(() => !app.byId('recoveryReissueCode'), 3000, 'reissue modal closed (legacy)');
      assertEq(headersOf(app).length, 2, 'legacy recovery header replaced in place (still 2 headers)');
      assertEq(await cryptoMapForSecret(app, normalizeCode(OLD_RECOVERY)), null, 'old v1.0.0 recovery code invalidated by reissue');
      assert(!!(await cryptoMapForSecret(app, normalizeCode(NEW_RECOVERY))), 'new recovery code header exists');
      await app.lock();
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 4000, 'recovery modal (new code)');
      assert(await recoveryExpectFail(app, OLD_RECOVERY), 'old code rejected on lock screen after reissue');
      await recoverySubmitOpenModal(app, NEW_RECOVERY);
      assertEq(app.errors.length, 0, 'no runtime errors in legacy v1.0.0 migration test');
    } finally { app.cleanup(); }
  });

  /* ---------- 12. v1.0.2 정적 보안·버전 검사 ---------- */
  await test('12. v1.0.3 정적 보안 검사: 위장/미끼/계산기 잔재 0, 패턴 평문 저장 금지, 필수 UI 문구·상수', async () => {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(html.includes('<meta name="app-version" content="1.0.3">'), 'index.html app-version = 1.0.3');
    assert(html.includes("var APP_VERSION = '1.0.3'"), 'APP_VERSION = 1.0.3');
    const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'package.json'), 'utf8'));
    assertEq(pkg.version, '1.0.3', 'package.json version = 1.0.3');

    // 미끼 금고·계산기·마스터 PIN·비밀 수식 UI 잔재 없음
    assert(!html.includes('미끼'), 'no decoy vault wording anywhere in index.html');
    assert(!/DURESS/.test(html), 'no DURESS section');
    assert(!html.includes('decoyPin') && !html.includes('decoyCreateBtn') && !html.includes('decoyChangeBtn') && !html.includes('decoyMsg'), 'no decoy vault UI ids');
    assert(!html.includes('decoyConfigured:') && !html.includes('wipeDecoy:') && !html.includes('decoyConfigured:'), 'no decoy settings/options written');
    assert(html.includes('o.wipeDecoy !== undefined'), 'legacy wipeDecoy option only read for cleanup');
    assert(!html.includes('calcScreen') && !html.includes('calcKeypad') && !html.includes('calcMain') && !html.includes('calcDisplay'), 'calculator disguise screen fully removed');
    assert(!html.includes('calc-key') && !html.includes('EQ_LONGPRESS') && !html.includes('checkSecretTrigger'), 'calculator keys / long-press / secret trigger logic removed');
    assert(!html.includes('pinNew') && !html.includes('pinChangeBtn') && !html.includes('pinStrength') && !html.includes('showSetupModal'), 'master PIN setup/change UI removed');
    assert(!html.includes('triggerInput') && !html.includes('checkSecretTrigger'), 'secret formula trigger input/logic removed');
    assert(html.includes("LS_TRIG = 'av_trig'") && html.includes('removeItem(LS_TRIG)'), 'legacy trigger key constant kept only for cleanup');
    assert(!html.includes('createDecoyVault') && !html.includes('DECOY_PHOTO'), 'decoy vault creation logic removed');
    assert(html.includes("meta.kindId === 'decoy'"), 'legacy decoy headers are explicitly ignored (never unlocked)');
    assert(html.includes("delete state.items[i].decoyConfigured"), 'legacy decoy setting field cleaned on save');

    // 첫 화면 패턴 설정/해제 UX 필수 문구·요소
    assert(html.includes('잠금 해제 패턴을 그려 주세요'), 'stage 1 setup title text present');
    assert(html.includes('확인을 위해 한 번 더 그려 주세요'), 'stage 2 setup confirm title text present');
    assert(html.includes('>금고 시작하기<'), '[금고 시작하기] button present');
    assert(html.includes('패턴을 잊으셨나요?'), 'forgot pattern recovery button present');
    assert(html.includes('id="setupScreen"') && html.includes('id="lockScreen"') && html.includes('id="revealScreen"'), 'setup/lock/reveal screens present');
    assert(html.includes('id="setupPad"') && html.includes('id="patternPad"') && html.includes("id: 'patternSetupPad'"), 'pattern pads present');
    assert(html.includes('id="recoveryRevealCode"') && html.includes('id="recoveryCopyBtn"') && html.includes('id="recoveryAck"'), 'recovery code reveal/copy/ack elements present');
    assert(html.includes("id: 'patternChangeBtn'") && html.includes("id: 'hideLineToggle'") && html.includes("id: 'recoveryReissueBtn'"), 'security tab controls present');
    assert(html.includes("id: 'idleSelect'") && html.includes("id: 'wipeToggle'"), 'auto-lock and wipe controls present');

    // 제로-지식 보안 상수·로직
    assert(html.includes('PATTERN_MIN_DOTS = 4'), 'pattern minimum 4 dots constant');
    assert(html.includes('PATTERN_MAX_FAILS = 5'), 'pattern 5-fail lock constant');
    assert(html.includes('KDF_ITERATIONS = 310000'), 'PBKDF2 310,000 iterations constant');
    assert(html.includes("type: 'pattern'") && html.includes("type: 'recovery'"), 'pattern/recovery header types built via buildHeader');
    assert(html.includes("tryUnlockSecret(patternStr, 'pattern')"), 'pattern unlock only matches pattern-type headers');
    assert(html.includes("tryUnlockSecret(pin, 'pin')"), 'legacy PIN fallback only matches legacy pin-type headers');
    assert(html.includes("tryUnlockSecret(code, 'recovery')"), 'recovery modal only matches recovery-type headers');
    assert(!/localStorage\.setItem\([^)]*patternStr/.test(html), 'pattern string is never passed to localStorage.setItem');
    assert(!/localStorage\.setItem\([^)]*state\.lockPin/.test(html), 'lock PIN is never passed to localStorage.setItem');
    assert(!/recordIntrusion\([^)]*patternStr/.test(html), 'intrusion log never receives the pattern string');
    assert(!/localStorage\.setItem\([^)]*code/.test(html), 'recovery code is never written to localStorage');
    assert(html.includes('patternLockUntil') && html.includes('pfails'), 'pattern lockout integrated into shared guard');
    assert(html.includes('crypto.getRandomValues') && html.includes('crypto.subtle'), 'WebCrypto only (no custom crypto)');
    assertEq((html.match(/innerHTML/g) || []).length, 0, 'no innerHTML usage');
    const lsConsts = html.match(/var LS_[A-Z]+ = 'av_[a-z]+';/g) || [];
    assertEq(new Set(lsConsts).size, 7, 'storage key constants: headers/guard/intr/opt/ptn/trig/ui');
  });

  /* ---------- 13. LockOn v1.0.3 브랜드·로고·에셋 정적 검증 ---------- */
  await test('13. LockOn(락온) v1.0.3 브랜드·로고·금고 문 에셋: 브랜드명 교체, 내부 매직/패키지 유지, 아이콘·스플래시·영상·WebP 검증', async () => {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(html.includes('<title>락온</title>'), 'page title = 락온');
    assert(!html.includes('VAULTON') && !html.includes('볼튼'), 'no leftover VAULTON wording');
    assert(!/AEGIS VAULT/.test(html.replace("var MAGIC = 'AEGIS_VAULT_V1';", '')), 'AEGIS VAULT brand removed except internal MAGIC');
    assert(html.includes("var MAGIC = 'AEGIS_VAULT_V1';"), 'internal MAGIC kept for v1.0.0~v1.0.2 compatibility');
    assert(html.includes('<div class="brand-name">LockOn</div>'), 'vault header wordmark LockOn');
    assert((html.match(/class="brand-top-name">LockOn</g) || []).length >= 3, 'setup/lock/reveal brand wordmark LockOn');
    assert(html.includes('락온 · ZERO-KNOWLEDGE VAULT'), 'Korean sub-wordmark 락온');
    assert(html.includes('락온 · Zero-Knowledge Vault v1.0.3'), 'vault header version v1.0.3');
    assert(html.includes('<meta name="app-version" content="1.0.3">') && html.includes("var APP_VERSION = '1.0.3'"), 'version 1.0.3 meta/const');
    assert(html.includes('src="lockon-logo.png"'), 'brand logo image used in UI');
    assert(html.includes('aria-label="LockOn 금고"'), 'vault aria-label LockOn');
    const strings = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values/strings.xml'), 'utf8');
    assert(strings.includes('<string name="app_name">락온</string>') && strings.includes('<string name="title_activity_main">락온</string>'), 'Android launcher/app label = 락온');
    const capCfg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'capacitor.config.json'), 'utf8'));
    assertEq(capCfg.appName, '락온', 'capacitor appName 락온');
    assertEq(capCfg.appId, 'com.aegisvault.app', 'package id untouched (com.aegisvault.app)');
    const gradle = fs.readFileSync(path.join(PROJECT, 'android/app/build.gradle'), 'utf8');
    assert(gradle.includes('applicationId "com.aegisvault.app"'), 'applicationId untouched');

    // 런처 아이콘 (모든 해상도 LockOn 로고로 교체됨: v1.0.2 아이콘과 바이트가 달라야 함)
    const DENS = { mdpi: [48, 108], hdpi: [72, 162], xhdpi: [96, 216], xxhdpi: [144, 324], xxxhdpi: [192, 432] };
    for (const [d, [legacy, fg]] of Object.entries(DENS)) {
      for (const [file, dim] of [['ic_launcher.png', legacy], ['ic_launcher_round.png', legacy], ['ic_launcher_foreground.png', fg]]) {
        const rel = 'android/app/src/main/res/mipmap-' + d + '/' + file;
        const abs = path.join(PROJECT, rel);
        assert(fs.existsSync(abs), rel + ' exists');
        const buf = fs.readFileSync(abs);
        const sz = pngSize(buf);
        assertEq(sz.width, dim, rel + ' width ' + dim);
        assertEq(sz.height, dim, rel + ' height ' + dim);
        assertEq(sz.colorType, 6, rel + ' RGBA');
        const oldBuf = cp.execSync('git -C ' + PROJECT + ' show d3b5bde:' + rel, { maxBuffer: 8 * 1024 * 1024 });
        assert(Buffer.compare(buf, oldBuf) !== 0, rel + ' replaced with LockOn artwork');
      }
    }
    for (const rel of ['android/app/src/main/res/drawable-port-xxxhdpi/splash.png', 'android/app/src/main/res/drawable-land-xxhdpi/splash.png', 'android/app/src/main/res/drawable/splash.png']) {
      const buf = fs.readFileSync(path.join(PROJECT, rel));
      const oldBuf = cp.execSync('git -C ' + PROJECT + ' show d3b5bde:' + rel, { maxBuffer: 8 * 1024 * 1024 });
      assert(Buffer.compare(buf, oldBuf) !== 0, rel + ' splash replaced with LockOn branding');
    }

    // www 미디어·로고 에셋
    const www = path.join(PROJECT, 'www');
    const logoBuf = fs.readFileSync(path.join(www, 'lockon-logo.png'));
    const logoSz = pngSize(logoBuf);
    assertEq(logoSz.width, 384, 'www/lockon-logo.png width 384');
    assertEq(logoSz.height, 384, 'www/lockon-logo.png height 384');
    assertEq(logoSz.colorType, 6, 'www/lockon-logo.png RGBA (circular badge)');
    assert(logoBuf.length > 100000 && logoBuf.length < 600000, 'www/lockon-logo.png size reasonable (' + logoBuf.length + ' bytes)');
    const closedBuf = fs.readFileSync(path.join(www, 'vault-door-closed.png'));
    const closedSz = pngSize(closedBuf);
    assertEq(closedSz.width, 756, 'vault-door-closed.png width 756');
    assertEq(closedSz.height, 1344, 'vault-door-closed.png height 1344');
    assert(closedBuf.length > 500000, 'vault-door-closed.png bundled with full quality');
    const webpBuf = fs.readFileSync(path.join(www, 'vault-door-open-anim.webp'));
    assert(webpBuf.slice(0, 4).toString() === 'RIFF' && webpBuf.slice(8, 12).toString() === 'WEBP', 'animated WebP RIFF/WEBP header');
    assert(webpBuf.includes(Buffer.from('ANIM')) && webpBuf.includes(Buffer.from('ANMF')), 'animated WebP has ANIM/ANMF animation chunks');
    assert(webpBuf.length >= 500 * 1024 && webpBuf.length <= 950 * 1024, 'animated WebP ~500-950KB, got ' + webpBuf.length);
    const mp4Buf = fs.readFileSync(path.join(www, 'vault-door-open.mp4'));
    assert(mp4Buf.includes(Buffer.from('avc1')) && mp4Buf.includes(Buffer.from('mp4a')), 'mp4 contains H.264 (avc1) + AAC (mp4a)');
    const ftypSize = mp4Buf.readUInt32BE(0);
    assert(mp4Buf.slice(4, 8).toString() === 'ftyp' && mp4Buf.slice(ftypSize + 4, ftypSize + 8).toString() === 'moov', 'mp4 faststart: ftyp -> moov box order');
    assert(mp4Buf.length >= 1024 * 1024 && mp4Buf.length <= 3 * 1024 * 1024, 'mp4 optimized ~1-3MB, got ' + mp4Buf.length);
    let probe = null;
    try {
      probe = JSON.parse(cp.execFileSync('ffprobe', ['-v', 'error', '-show_entries', 'format=duration:stream=codec_name,width,height,codec_type', '-of', 'json', path.join(www, 'vault-door-open.mp4')]).toString());
    } catch (e) { probe = null; }
    if (probe) {
      const v = probe.streams.find(s => s.codec_type === 'video');
      const a = probe.streams.find(s => s.codec_type === 'audio');
      assert(v && v.codec_name === 'h264' && v.width === 720 && v.height === 1280, 'ffprobe: H.264 720x1280 video');
      assert(a && a.codec_name === 'aac', 'ffprobe: AAC audio track kept');
      assert(parseFloat(probe.format.duration) > 4.8 && parseFloat(probe.format.duration) < 5.2, 'ffprobe: ~5s duration');
    }

    // CSS / DOM: 닫힌 문 배경 + 어두운 스크림 + 패턴 가독성 + 오버레이
    assert(/\.lock-screen\s*\{[^}]*url\("vault-door-closed\.png"\)/.test(html), 'lock/setup/reveal screens use vault-door-closed.png background');
    const lockCss = (html.match(/\.lock-screen\s*\{([^}]*)\}/) || ['', ''])[1];
    assert(/linear-gradient\(180deg, rgba\(5, 8, 13, \.[\d]+\)/.test(lockCss), 'dark translucent scrim over closed door');
    const canvasCss = (html.match(/\.pattern-canvas\s*\{([^}]*)\}/) || ['', ''])[1];
    assert(/rgba\(8, 12, 20, \.7\d\)/.test(canvasCss) && /backdrop-filter: blur\(/.test(canvasCss), 'pattern pad has dark translucent glass + blur for legibility');
    assert(html.includes('.busy-ring') && html.includes('@keyframes busySpin') && html.includes('id="busyOverlay"') && html.includes('id="busyRing"'), 'gold spinner UI present');
    assert(/\.busy-ring\s*\{[^}]*border-top-color: #e5c07b/.test(html), 'spinner ring is gold');
    assert(html.includes('id="doorOverlay"') && html.includes('id="doorVideo"') && html.includes('id="doorFallbackImg"') && html.includes('id="doorSkipBtn"'), 'door overlay elements present');
    assert(/<video id="doorVideo"[^>]*src="vault-door-open\.mp4"[^>]*playsinline[^>]*preload="auto"/.test(html), 'doorVideo has src, playsinline, preload=auto');
    assert(html.includes('>건너뛰기</button>'), 'skip button label 건너뛰기');
    assert(html.includes('src="vault-door-open-anim.webp"'), 'WebP fallback image element');
    assert(html.includes('canPlayType') && html.includes('doorCanUseVideo'), 'video capability detection with WebP fallback');
  });

  /* ---------- 14. PBKDF2 310,000 유지 · Promise.all 병렬 · 스피너/yield ---------- */
  await test('14. v1.0.3 금고 생성 최적화: KDF 310,000회 유지, 패턴∥복구 헤더 Promise.all 병렬, 골드 스피너+경과 시간, rAF→setTimeout(30ms) 양보', async () => {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(html.includes('KDF_ITERATIONS = 310000'), 'KDF_ITERATIONS still 310000');
    const cvf = (html.match(/function createVaultFromPattern[\s\S]*?\n  \}/) || [''])[0];
    assert(/return Promise\.all\(\[[\s\S]*type: 'pattern'[\s\S]*type: 'recovery'[\s\S]*\]\)/.test(cvf), 'createVaultFromPattern builds pattern+recovery headers via Promise.all([...])');
    assert(!/buildHeader\(\{ type: 'pattern'[\s\S]{0,240}\}\)\.then\([\s\S]{0,240}buildHeader\(/.test(cvf), 'no sequential buildHeader().then(buildHeader) chain');
    const yfp = (html.match(/function yieldForPaint\(\)[\s\S]*?\n  \}/) || [''])[0];
    const iRaf = yfp.indexOf('requestAnimationFrame(function () {');
    const iSt30 = yfp.indexOf('setTimeout(function () { clearTimeout(guard); finish(); }, 30)');
    assert(iRaf >= 0 && iSt30 > iRaf, 'yieldForPaint: requestAnimationFrame -> setTimeout(..., 30)');
    const rbt = (html.match(/function runBusyTask\(label, task\)[\s\S]*?\n  \}/) || [''])[0];
    assert(rbt.indexOf('showBusy(label)') >= 0 && rbt.indexOf('yieldForPaint()') > rbt.indexOf('showBusy(label)') && rbt.indexOf('task()') > rbt.indexOf('yieldForPaint()'), 'runBusyTask order: showBusy -> yieldForPaint -> task');
    assert((rbt.match(/hideBusy\(\)/g) || []).length >= 2, 'runBusyTask hides spinner on both success and error paths');
    assert(html.includes("runBusyTask('암호화 키 생성 중…', function () { return createVaultFromPattern(patternStr, code); })"), 'setup wraps createVaultFromPattern with spinner+yield');
    assert(html.includes("runBusyTask('잠금 해제 키 확인 중…', function () { return tryUnlockSecret(patternStr, 'pattern'); })"), 'pattern unlock wraps tryUnlockSecret with spinner+yield');
    assert(html.includes("runBusyTask('복구 코드 확인 중…', function () { return tryUnlockSecret(code, 'recovery'); })"), 'recovery unlock wraps tryUnlockSecret with spinner+yield');
    assert(html.includes("runBusyTask('새 패턴 키 생성 중…', function () { return registerPattern(str); })"), 'pattern change wraps registerPattern with spinner+yield');
    assert(html.includes("runBusyTask('복구 코드 키 생성 중…', function () { return reissueRecoveryCode(); })"), 'recovery reissue wraps reissueRecoveryCode with spinner+yield');

    // 런타임: deriveKey 동시성 계측 + 인위 지연으로 스피너/경과 시간 관찰
    const app = bootApp();
    const subtleObj = app.window.crypto.subtle;
    const origDerive = subtleObj.deriveKey.bind(subtleObj);
    let delayMs = 420, inFlight = 0, maxInFlight = 0, deriveCalls = 0;
    subtleObj.deriveKey = function (alg, base, derived, extractable, usage) {
      if (alg && alg.name === 'PBKDF2') {
        deriveCalls++; inFlight++; maxInFlight = Math.max(maxInFlight, inFlight);
        return new Promise((resolve, reject) => {
          setTimeout(() => {
            Promise.resolve(origDerive(alg, base, derived, extractable, usage)).then(
              v => { inFlight--; resolve(v); },
              e => { inFlight--; reject(e); });
          }, delayMs);
        });
      }
      return origDerive(alg, base, derived, extractable, usage);
    };
    try {
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden on setup start');
      const rafOrig = app.window.requestAnimationFrame.bind(app.window);
      let rafCalls = 0;
      app.window.requestAnimationFrame = function (cb) { rafCalls++; return rafOrig(cb); };
      const stOrig = app.window.setTimeout.bind(app.window);
      const timeoutLog = [];
      app.window.setTimeout = function (cb, ms) {
        timeoutLog.push(ms);
        const args = Array.prototype.slice.call(arguments, 2);
        return stOrig.apply(null, [cb, ms].concat(args));
      };
      app.drawPattern(PAT, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupTitle').textContent.includes('한 번 더'), 3000, 'setup confirm');
      app.drawPattern(PAT, { canvas: app.byId('setupPad') });
      // drawPattern 직후(동기) 스피너가 이미 DOM에 표시되어 있어야 한다
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately after 2nd pattern');
      assert(app.byId('busyText').textContent.startsWith('암호화 키 생성 중… 0.0s'), 'spinner initial text = label + 0.0s (got ' + app.byId('busyText').textContent + ')');
      assert(app.byId('busyRing').className.includes('busy-ring'), 'gold ring element present');
      assert(app.byId('busySub').textContent.includes('310,000'), 'spinner subtext shows PBKDF2 310,000');
      assert(rafCalls >= 1, 'requestAnimationFrame called to yield for paint before WebCrypto');
      await sleep(300);
      assert(app.isVisible('busyOverlay'), 'spinner stays visible while PBKDF2 delayed');
      const elapsedText = app.byId('busyText').textContent;
      assert(/^암호화 키 생성 중… (?!0\.0s)\d+\.\ds$/.test(elapsedText), 'elapsed counter advances during PBKDF2 (got ' + elapsedText + ')');
      await waitFor(() => app.isVisible('revealScreen'), 25000, 'reveal screen after parallel setup');
      const RECOVERY = app.byId('recoveryRevealCode').textContent.trim();
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after setup completes');
      assert(timeoutLog.includes(30), 'setTimeout(..., 30) paint yield used');
      assertEq(deriveCalls, 2, 'exactly 2 PBKDF2 derivations for setup (pattern + recovery)');
      assertEq(maxInFlight, 2, 'pattern & recovery PBKDF2 ran concurrently (max in-flight deriveKey = 2, Promise.all)');

      app.byId('recoveryAck').checked = true;
      app.byId('recoveryAck').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      app.clickEl(app.byId('recoveryStartBtn'));
      await waitFor(() => app.isVisible('vaultScreen'), 4000, 'vault after start');
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');

      // 잠금 해제 스피너 + yield
      delayMs = 260;
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen');
      rafCalls = 0;
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on pattern unlock');
      assert(app.byId('busyText').textContent.startsWith('잠금 해제 키 확인 중… 0.0s'), 'unlock spinner label (got ' + app.byId('busyText').textContent + ')');
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'vault after pattern unlock');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after pattern unlock');
      assert(rafCalls >= 1, 'requestAnimationFrame used on unlock');

      // 잘못된 패턴: 스피너 표시 후 해제 + 실패 처리
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen 2');
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on wrong pattern attempt');
      await waitFor(() => guardOf(app).pfails === 1, 12000, 'wrong pattern processed');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after wrong pattern');
      assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'wrong pattern message shown');

      // 복구 코드 모달 스피너
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 3000, 'recovery modal');
      app.setValue(app.byId('recoveryInput'), RECOVERY);
      app.clickEl(app.byId('recoverySubmitBtn'));
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on recovery code submit');
      assert(app.byId('busyText').textContent.startsWith('복구 코드 확인 중… 0.0s'), 'recovery spinner label');
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'vault via recovery code');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after recovery unlock');
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 3');

      // 패턴 변경 스피너
      app.switchTab('security');
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'security tab');
      app.clickEl(app.byId('patternChangeBtn'));
      await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern change pad');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'pattern change confirm');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on pattern change');
      assert(app.byId('busyText').textContent.startsWith('새 패턴 키 생성 중… 0.0s'), 'pattern change spinner label');
      await waitFor(() => app.byId('patternChangeBtn'), 15000, 'pattern changed');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after pattern change');

      // 복구 코드 재발급 스피너
      await waitFor(() => app.byId('recoveryReissueBtn'), 3000, 'reissue btn');
      app.clickEl(app.byId('recoveryReissueBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reissue confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on recovery reissue');
      assert(app.byId('busyText').textContent.startsWith('복구 코드 키 생성 중… 0.0s'), 'reissue spinner label');
      await waitFor(() => app.byId('recoveryReissueCode'), 20000, 'reissue modal');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after reissue');
      assertEq(app.errors.length, 0, 'no runtime errors in spinner/parallel test');
    } finally {
      try { delete subtleObj.deriveKey; } catch (e) {}
      app.cleanup();
    }
  });

  /* ---------- 14b. 병렬 생성 예외 시 안전 해제 ---------- */
  await test('14b. createVaultFromPattern 병렬 실행 예외 시 스피너·setupBusy·패드 잠금 안전 해제 후 재시도 성공', async () => {
    const app = bootApp();
    const subtleObj = app.window.crypto.subtle;
    const origDerive = subtleObj.deriveKey.bind(subtleObj);
    let failNext = 0;
    subtleObj.deriveKey = function (alg, base, derived, extractable, usage) {
      if (alg && alg.name === 'PBKDF2' && failNext > 0) {
        failNext--;
        return Promise.reject(new Error('simulated pbkdf2 failure'));
      }
      return origDerive(alg, base, derived, extractable, usage);
    };
    try {
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen');
      app.drawPattern(PAT, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupTitle').textContent.includes('한 번 더'), 3000, 'setup confirm');
      failNext = 2; // 패턴·복구 코드 병렬 PBKDF2 모두 실패
      app.drawPattern(PAT, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupMsg').textContent.includes('금고 생성 중 오류'), 12000, 'setup error message');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after failure (finally-like release)');
      assert(!app.byId('setupPad').classList.contains('disabled'), 'setup pad re-enabled after failure');
      assert(app.isVisible('setupScreen') && !app.isVisible('revealScreen'), 'stays on setup screen after failure');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'setup title reset after failure');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'no headers saved on failed creation');
      failNext = 0;
      const code = await app.setupVault(PAT);
      assert(/^[A-Z2-9]{4}-/.test(code), 'retry after failure succeeds');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after successful retry');
      assertEq(app.errors.length, 0, 'no runtime errors in failure-safety test');
    } finally {
      try { delete subtleObj.deriveKey; } catch (e) {}
      app.cleanup();
    }
  });

  /* ---------- 15a. 금고 문 열림 영상 ---------- */
  await test('15a. v1.0.3 금고 문 열림 영상: 설정 진입·패턴·복구 코드 해제 시 재생, ended/skip, 소리 막힘 muted 재시도, WebP 폴백 자동 전환', async () => {
    const app = bootApp();
    try {
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      assert(html.includes('var DOOR_MAX_MS = 5800'), 'DOOR_MAX_MS safe timer constant 5800ms');
      assert(!app.isVisible('doorOverlay'), 'door overlay hidden initially');
      const RECOVERY = await app.setupVault(PAT, { stopAtReveal: true });
      assert(app.isVisible('revealScreen') && !app.isVisible('doorOverlay'), 'door NOT played before [금고 시작하기] (recovery code shown first)');
      app.byId('recoveryAck').checked = true;
      app.byId('recoveryAck').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      app.clickEl(app.byId('recoveryStartBtn'));
      assert(app.isVisible('vaultScreen'), 'vault screen shown behind door overlay');
      assert(app.isVisible('doorOverlay'), 'door overlay starts on [금고 시작하기]');
      // jsdom: canPlayType() === '' → WebP 애니메이션 폴백 자동 선택
      assert(app.isVisible('doorFallbackImg') && !app.isVisible('doorVideo'), 'WebP animation fallback used where <video> cannot play mp4');
      assertEq(app.byId('doorFallbackImg').getAttribute('src'), 'vault-door-open-anim.webp', 'fallback img src = vault-door-open-anim.webp');
      assertEq(app.byId('doorSkipBtn').textContent, '건너뛰기', 'skip button label');
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 2000, 'door hidden after skip');
      assert(app.isVisible('vaultScreen'), 'vault fully visible after skip');

      // --- mp4 경로 시뮬레이션: canPlayType + play() 스텁 ---
      const video = app.byId('doorVideo');
      let plays = [];
      video.canPlayType = function (t) { return 'maybe'; };
      video.play = function () { plays.push(this.muted); return Promise.resolve(); };
      video.pause = function () {};
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('doorOverlay'), 15000, 'door overlay after pattern unlock');
      assert(app.isVisible('doorVideo') && !app.isVisible('doorFallbackImg'), 'mp4 path: video shown, WebP fallback hidden');
      assertEq(plays.length, 1, 'video.play() called once');
      assertEq(plays[0], false, 'first play attempt unmuted (sound on)');
      assertEq(video.currentTime, 0, 'currentTime reset to 0 before play');
      video.dispatchEvent(new app.window.Event('ended'));
      assert(app.byId('doorOverlay').className.includes('fade-out'), 'fade transition starts on ended');
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door hidden after ended');
      assert(app.isVisible('vaultScreen'), 'vault main visible after ended');

      // --- 소리 재생 막힘 → muted 재시도 ---
      plays = [];
      let attempt = 0;
      video.play = function () {
        attempt++;
        plays.push(this.muted);
        if (attempt === 1) { const e = new Error('NotAllowedError'); e.name = 'NotAllowedError'; return Promise.reject(e); }
        return Promise.resolve();
      };
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('doorOverlay'), 15000, 'door overlay 2');
      await waitFor(() => plays.length === 2, 2000, 'play retry after rejection');
      assertEq(plays[0], false, 'first attempt with sound');
      assertEq(plays[1], true, 'retry muted when sound playback is blocked');
      assertEq(video.muted, true, 'video muted after retry');
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door hidden after skip 2');

      // --- play() 재시도도 실패 → WebP 폴백 자동 전환 ---
      video.play = function () { return Promise.reject(new Error('NotSupportedError')); };
      video.muted = false;
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('doorOverlay'), 15000, 'door overlay 3');
      await waitFor(() => app.isVisible('doorFallbackImg') && !app.isVisible('doorVideo'), 3000, 'fallback after play() rejects twice');
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door hidden after skip 3');

      // --- 복구 코드 해제 → 문 열림 영상, 잠그면 즉시 정리 ---
      await app.lock();
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 3000, 'recovery modal');
      app.setValue(app.byId('recoveryInput'), RECOVERY);
      app.clickEl(app.byId('recoverySubmitBtn'));
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'vault reopened via recovery code');
      assert(app.isVisible('doorOverlay'), 'door overlay on recovery code unlock');
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen after manual lock during door');
      assert(!app.isVisible('doorOverlay'), 'door overlay cancelled on lock');
      assertEq(app.errors.length, 0, 'no runtime errors in door video test');
    } finally { app.cleanup(); }
  });

  /* ---------- 15b. 금고 문 안전 타이머 5.8초 ---------- */
  await test('15b. v1.0.3 금고 문 안전 타이머: ended/건너뛰기 없이 5.8초 후 자동으로 금고 메인 전환 (WebP 5초 애니메이션 폴백)', async () => {
    const app = bootApp();
    try {
      await app.setupVault(PAT, { stopAtReveal: true });
      app.byId('recoveryAck').checked = true;
      app.byId('recoveryAck').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      const t0 = Date.now();
      app.clickEl(app.byId('recoveryStartBtn'));
      assert(app.isVisible('doorOverlay'), 'door overlay visible right after start');
      await sleep(3000);
      assert(app.isVisible('doorOverlay'), 'door overlay still visible at 3s');
      await waitFor(() => !app.isVisible('doorOverlay'), 6000, 'door auto-finished by 5.8s safety timer');
      const elapsed = Date.now() - t0;
      assert(elapsed >= 5600 && elapsed <= 7500, 'door auto-closed by ~5.8s safety timer + 0.42s fade (got ' + elapsed + 'ms)');
      assert(app.isVisible('vaultScreen'), 'vault main visible after safety timer');
      assertEq(app.errors.length, 0, 'no runtime errors in door safety timer test');
    } finally { app.cleanup(); }
  });

  /* ---------- 16. v1.0.2 레거시 헤더 호환 ---------- */
  await test('16. v1.0.2 금고(헤더·암호문·settings) 그대로 LockOn v1.0.3으로 부팅 → 같은 패턴·복구 코드로 열기·메모 복호화', async () => {
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show d3b5bde:www/index.html').toString();
    assert(legacyHtml.includes('<meta name="app-version" content="1.0.2">'), 'legacy fixture is the real v1.0.2 HTML');
    const TITLE = 'v1.0.2 레거시 금고 메모';
    const BODY = 'LEGACY_V102_SECRET_c0b8';
    let oldDump, RECOVERY;
    {
      const oldApp = bootApp({ html: legacyHtml });
      try {
        RECOVERY = await oldApp.setupVault(PAT);
        await oldApp.addNote(TITLE, BODY);
        oldDump = await oldApp.dumpStorage();
        assertEq(JSON.parse(oldDump.local.av_hdrs).list.length, 2, 'v1.0.2 vault headers = pattern + recovery');
      } finally { oldApp.cleanup(); }
    }
    const app = bootApp({ seedLocal: oldDump.local });
    try {
      await app.seedIdb(oldDump.idb);
      await waitFor(() => app.isVisible('lockScreen'), 4000, 'v1.0.3 boots to lock screen for v1.0.2 vault');
      assertEq(headersOf(app).length, 2, 'v1.0.2 headers loaded untouched');
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('vaultScreen'), 25000, 'v1.0.2 pattern opens v1.0.3 vault');
      assert(app.isVisible('doorOverlay'), 'door video plays after unlocking legacy vault');
      app.clickEl(app.byId('doorSkipBtn'));
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door skipped');
      assert(app.byId('vaultMain').textContent.includes(TITLE), 'v1.0.2 note decrypted in LockOn v1.0.3');
      assertEq(app.byId('vaultStatusLabel').textContent, '암호화 활성', 'vault status label');
      await app.lock();
      app.clickEl(app.byId('forgotBtn'));
      await waitFor(() => app.byId('recoveryInput'), 3000, 'recovery modal');
      app.setValue(app.byId('recoveryInput'), RECOVERY);
      app.clickEl(app.byId('recoverySubmitBtn'));
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'v1.0.2 recovery code opens v1.0.3 vault');
      assertEq(app.errors.length, 0, 'no runtime errors with v1.0.2 storage');
    } finally { app.cleanup(); }
  });

  /* ---------- 결과 저장 ---------- */
  const summary = '\n========================================\nTOTAL: ' + pass + ' passed, ' + fail + ' failed\n' + resultsLog.join('\n') + '\n';
  console.log(summary);
  if (fail > 0) {
    console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
  }
  fs.writeFileSync(RESULTS_PATH, 'LockOn (락온) v1.0.3 test results @ ' + new Date().toISOString() + '\n' + summary + (fail ? '\nFAILURES:\n' + failures.map(f => ' - ' + f).join('\n') + '\n' : ''));
  process.exit(fail === 0 ? 0 : 1);
}


main().catch(e => { console.error('SUITE CRASH', e); process.exit(2); });
