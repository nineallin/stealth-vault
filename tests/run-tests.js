'use strict';
/**
 * AEGIS VAULT (가칭) — 보안·기능 전수 자동 검증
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

async function attemptWrong(app, pin, expectFails) {
  app.clickKey('AC');
  app.typeDigits(pin);
  app.clickKey('=');
  await waitFor(() => {
    try { return JSON.parse(app.window.localStorage.getItem('av_guard')).fails >= expectFails; }
    catch (e) { return false; }
  }, 10000, 'fails >= ' + expectFails);
}
function clearLockout(app) {
  const g = JSON.parse(app.window.localStorage.getItem('av_guard'));
  g.lockUntil = Date.now() - 1000;
  app.window.localStorage.setItem('av_guard', JSON.stringify(g));
}
function guardOf(app) { return JSON.parse(app.window.localStorage.getItem('av_guard') || '{}'); }
function headersOf(app) {
  try { return JSON.parse(app.window.localStorage.getItem('av_hdrs') || '{"list":[]}').list; } catch (e) { return []; }
}
function intrusionsOf(app) {
  try { return JSON.parse(app.window.localStorage.getItem('av_intr') || '[]'); } catch (e) { return []; }
}

/** Independent crypto verification using Node WebCrypto directly against raw storage. */
async function cryptoMapForPin(app, pin) {
  const dump = await app.dumpStorage();
  const headers = JSON.parse(dump.local.av_hdrs).list;
  let meta = null;
  for (const h of headers) {
    try {
      const salt = new Uint8Array(b64(h.salt));
      const baseKey = await subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
      const kek = await subtle.deriveKey({ name: 'PBKDF2', salt, iterations: h.it, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b64(h.iv)) }, kek, new Uint8Array(b64(h.ct)));
      meta = JSON.parse(dec.decode(pt));
      break;
    } catch (e) { /* try next header */ }
  }
  if (!meta) return null;
  const dek = await subtle.importKey('raw', new Uint8Array(b64(meta.dek)), { name: 'AES-GCM' }, false, ['decrypt']);
  const decrypted = [];
  for (const rec of dump.idb) {
    try {
      const iv = new Uint8Array(Buffer.from(rec.ivB64, 'base64'));
      const ct = new Uint8Array(Buffer.from(rec.ctB64, 'base64'));
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, dek, ct);
      const obj = JSON.parse(dec.decode(pt));
      obj.__recordId = rec.id;
      decrypted.push(obj);
    } catch (e) { /* GCM auth failure = other vault or tampered */ }
  }
  return { meta, decrypted };
}

function makeTinyPng() {
  // 1x1 transparent PNG (67 bytes)
  return Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64');
}

/* ---------- 3x3 pattern pad test helpers ---------- */
// canvas logical dot centers: (60|150|240, 60|150|240), index = row*3 + col
function drawPattern(app, dots, opts = {}) {
  const canvas = opts.canvas || app.byId('patternPad') || app.byId('patternSetupPad');
  if (!canvas) throw new Error('drawPattern: no canvas');
  const pt = (i) => ({ x: 60 + (i % 3) * 90, y: 60 + Math.floor(i / 3) * 90 });
  const down = pt(dots[0]);
  canvas.dispatchEvent(new app.window.MouseEvent('pointerdown', { bubbles: true, clientX: down.x, clientY: down.y }));
  for (let k = 1; k < dots.length; k++) {
    const p = pt(dots[k]);
    app.window.dispatchEvent(new app.window.MouseEvent('pointermove', { bubbles: true, clientX: p.x, clientY: p.y }));
  }
  const up = pt(dots[dots.length - 1]);
  app.window.dispatchEvent(new app.window.MouseEvent('pointerup', { bubbles: true, clientX: up.x, clientY: up.y }));
}
async function registerPatternViaUI(app, dots) {
  app.switchTab('security');
  await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern setup pad');
  drawPattern(app, dots, { canvas: app.byId('patternSetupPad') });
  await waitFor(() => app.byId('patternSetupMsg') && app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'pattern confirm stage');
  drawPattern(app, dots, { canvas: app.byId('patternSetupPad') });
  await waitFor(() => app.byId('patternChangeBtn'), 12000, 'pattern registered');
}
async function longPressEquals(app) {
  const eq = app.document.querySelector('.calc-key[data-key="="]');
  eq.dispatchEvent(new app.window.MouseEvent('pointerdown', { bubbles: true }));
  try {
    await waitFor(() => !app.byId('lockScreen').classList.contains('hidden'), 3000, 'lock screen (long press =)');
  } finally {
    eq.dispatchEvent(new app.window.MouseEvent('pointerup', { bubbles: true }));
  }
}
async function clickLockPin(app, pin) {
  for (const ch of String(pin)) app.clickEl(app.document.querySelector('.pin-key[data-pkey="' + ch + '"]'));
  app.clickEl(app.document.querySelector('.pin-key[data-pkey="ok"]'));
}
function localStorageKeyNames(dump) { return Object.keys(dump.local || {}).join(','); }
function uiPrefOf(app) { try { return JSON.parse(app.window.localStorage.getItem('av_ui') || 'null'); } catch (e) { return null; } }
function trigOf(app) { try { return JSON.parse(app.window.localStorage.getItem('av_trig') || 'null'); } catch (e) { return null; } }
function ptnOf(app) { try { return JSON.parse(app.window.localStorage.getItem('av_ptn') || 'null'); } catch (e) { return null; } }

/* ============================================================ */
async function main() {
  const results = [];

  /* ---------- 1. 계산기 정확성 ---------- */
  await test('1. 계산기 사칙연산·퍼센트·부호·오류 처리 정확성', async () => {
    const app = bootApp();
    try {
      await waitFor(() => app.byId('setupLater'), 4000, 'setup modal');
      app.clickEl(app.byId('setupLater'));
      await waitFor(() => !app.byId('setupPin'), 2000, 'setup dismissed');
      async function calc(keys) {
        app.clickKey('AC');
        for (const k of keys) app.clickKey(k);
        app.clickKey('=');
        return app.byId('calcMain').textContent;
      }
      assertEq(await calc('12+7'.split('')), '19', '12+7');
      assertEq(app.byId('calcHistory').textContent, '12+7 =', 'history 12+7 =');
      assertEq(await calc('9-4'.split('')), '5', '9-4');
      assertEq(await calc('6×7'.split('')), '42', '6×7');
      assertEq(await calc('8÷2'.split('')), '4', '8÷2');
      assertEq(await calc('0.1+0.2'.split('')), '0.3', '0.1+0.2 floating fix');
      assertEq(await calc('2+3×4'.split('')), '14', 'precedence 2+3×4');
      assertEq(await calc('200+10%'.split('')), '220', '200+10%');
      assertEq(await calc('300-25%'.split('')), '225', '300-25%');
      assertEq(await calc('50×20%'.split('')), '10', '50×20%');
      assertEq(await calc('10%'.split('')), '0.1', '10%');
      assertEq(await calc('1.5+2.25'.split('')), '3.75', '1.5+2.25');
      assertEq(await calc('1÷3'.split('')), '0.333333333333', '1÷3 12-significant rounding');
      assertEq(await calc('5÷0'.split('')), '오류', 'divide by zero -> 오류');
      app.clickKey('AC');
      assertEq(app.byId('calcMain').textContent, '0', 'AC resets to 0');
      for (const k of '123') app.clickKey(k);
      app.clickKey('back');
      assertEq(app.byId('calcMain').textContent, '12', 'backspace removes last digit');
      // = 이후 연속 연산
      app.clickKey('AC');
      for (const k of '12+7') app.clickKey(k);
      app.clickKey('=');
      assertEq(app.byId('calcMain').textContent, '19', '12+7=19 before chained');
      app.clickKey('×');
      app.clickKey('2');
      app.clickKey('=');
      assertEq(app.byId('calcMain').textContent, '38', 'chained ×2 after equals');
      // 소수점 중복 입력 무시
      app.clickKey('AC');
      for (const k of '1..5') app.clickKey(k);
      assertEq(app.byId('calcMain').textContent, '1.5', 'duplicate dot ignored');
      // 키보드 입력
      app.document.dispatchEvent(new app.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      app.document.dispatchEvent(new app.window.KeyboardEvent('keydown', { key: '8', bubbles: true }));
      app.document.dispatchEvent(new app.window.KeyboardEvent('keydown', { key: '*', bubbles: true }));
      app.document.dispatchEvent(new app.window.KeyboardEvent('keydown', { key: '9', bubbles: true }));
      app.document.dispatchEvent(new app.window.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      assertEq(app.byId('calcMain').textContent, '72', 'keyboard 8*9=72');
      assertEq(app.errors.length, 0, 'no jsdom runtime errors in calculator test');
    } finally { app.cleanup(); }
  });

  /* ---------- 2. PBKDF2 + AES-256-GCM 저장소 평문 부재 ---------- */
  const PIN = '482913';
  let sharedBackupBundle = null;
  await test('2. PBKDF2(310,000)+AES-256-GCM 암호화 및 저장소 평문 0바이트 증명', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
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
      assertEq(headers.length, 2, 'headers = pin + recovery (2)');
      for (const h of headers) {
        assertEq(h.kdf, 'PBKDF2-SHA256', 'header kdf');
        assertEq(h.it, 310000, 'header iterations = 310,000');
        assertEq(b64(h.salt).length, 16, 'header salt = 16 bytes');
        assertEq(b64(h.iv).length, 12, 'header iv = 12 bytes');
        assert(b64(h.ct).length >= 16 + 32, 'header ct contains GCM tag + wrapped DEK');
      }
      assert(headers[0].salt !== headers[1].salt, 'pin/recovery headers have independent random salts');
      assert(headers[0].iv !== headers[1].iv, 'pin/recovery headers have independent IVs');

      // IDB 레코드 구조 검증
      const dump = await app.dumpStorage();
      assertEq(dump.idb.length, 4, 'IDB records = settings + note + photo + file (4)');
      const ivSet = new Set();
      for (const rec of dump.idb) {
        assertEq(rec.ivLen, 12, 'each item has 12-byte random IV');
        assert(rec.ctLen >= 16 + 10, 'ciphertext includes 16-byte GCM tag');
        ivSet.add(rec.ivB64);
      }
      assertEq(ivSet.size, 4, 'all item IVs are unique');
      // 원시 레코드 키 검사
      for (const rec of dump.idb) {
        assertEq(rec.recordKeys.slice().sort().join(','), 'ct,id,iv', 'raw record fields limited to id/iv/ct');
      }

      // 평문·PIN·파일명 0건 검증 (localStorage + IDB 원문/Base64 전체)
      const hay = app.storageSearchText(dump);
      const secrets = [PIN, NOTE_TITLE, NOTE_BODY, 'CONFIDENTIAL_MEMO_BODY_7f3a9c', photoName, fileName, 'CONFIDENTIAL_SALARY_987654321', 'payroll', '급여 협상'];
      for (const s of secrets) {
        assert(!hay.includes(s), 'raw storage does NOT contain plaintext: ' + s);
      }
      const localStr = JSON.stringify(dump.local);
      assert(!localStr.includes('note') && !localStr.includes('photo') && !localStr.includes('file'), 'localStorage has no item type metadata');
      assert(!localStr.includes('"title"') && !localStr.includes('"body"'), 'localStorage has no note fields');
      assert(!/pin/i.test(Object.keys(dump.local).join(',')), 'no PIN-named localStorage keys');
      assert(!localStr.includes('482913'), 'PIN not in localStorage');

      // 잠금 → 재잠금 해제 후 복호화 확인
      app.lock();
      assert(!app.isVisible('vaultScreen') || app.byId('vaultScreen').classList.contains('hidden'), 'locked: vault hidden');
      assert(app.isVisible('calcScreen'), 'locked: calculator shown');
      assertEq(await app.unlockWithPin(PIN), true, 'unlock with correct PIN');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'note title decrypted after unlock');
      app.switchTab('photos');
      await waitFor(() => app.document.querySelectorAll('.photo-thumb').length === 1, 3000, 'photo grid');
      assertEq(app.document.querySelector('.photo-thumb img').getAttribute('alt'), photoName, 'photo name decrypted');
      app.switchTab('files');
      await waitFor(() => app.document.querySelectorAll('.item-card').length === 1, 3000, 'file list');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('fileTextPreview'), 3000, 'file detail preview');
      assertEq(app.byId('fileTextPreview').textContent, fileContent, 'file text preview decrypted exactly');
      // 복호화 다운로드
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
      app.lock();
      const recs = (await app.dumpStorage()).idb;
      const cmap = await cryptoMapForPin(app, PIN);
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
      assertEq(await app.unlockWithPin(PIN), true, 'unlock after tampering still succeeds');
      let visible = 0;
      for (const tab of ['notes', 'photos', 'files']) {
        app.switchTab(tab);
        visible += app.document.querySelectorAll('.item-card, .photo-thumb').length;
      }
      assertEq(visible, 2, 'tampered (1-byte flipped) item rejected by AES-GCM auth, other 2 intact');
      assertEq(app.errors.length, 0, 'no runtime errors in crypto test');
    } finally { app.cleanup(); }
  });

  /* ---------- 3. 잘못된 PIN / 쿨다운 / 침입 로그 / 자폭 ---------- */
  await test('3. 잘못된 PIN 거부·지수 쿨다운(5/7/9회)·침입 로그·자폭 옵션', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      app.lock();
      let fails = 0;
      for (let i = 1; i <= 5; i++) {
        await attemptWrong(app, '111111', ++fails);
        const g = guardOf(app);
        assertEq(g.fails, i, 'failure count ' + i);
        if (i < 5) assert(!g.lockUntil || g.lockUntil < Date.now(), 'no cooldown before 5th failure');
      }
      let g = guardOf(app);
      const cd5 = g.lockUntil - Date.now();
      assert(cd5 > 25000 && cd5 <= 30000, '5th failure -> 30s cooldown (got ' + cd5 + 'ms)');
      // 계산기 위장: 실패해도 계산기 결과만 표시(잠금/오류 노출 없음)
      assertEq(app.byId('calcMain').textContent, '111111', 'wrong PIN still looks like normal calculation');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'vault stays hidden after wrong PIN');

      // 침입 로그: 실패 시각 + 입력 길이만, PIN 값 자체는 없음
      let logs = intrusionsOf(app);
      assertEq(logs.length, 5, 'intrusion log has 5 entries');
      for (const e of logs) {
        assert(typeof e.t === 'number' && e.len === 6 && e.r === 'fail', 'log entry = {t, len:6, r:fail}');
        assertEq(Object.keys(e).sort().join(','), 'len,r,t', 'log entry contains ONLY t/len/r (no PIN)');
      }
      assert(!JSON.stringify(logs).includes('111111'), 'intrusion log never stores the attempted PIN');

      // 쿨다운 중 올바른 PIN 입력도 차단
      app.clickKey('AC'); app.typeDigits(PIN); app.clickKey('=');
      await sleep(500);
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'correct PIN blocked during cooldown');
      assertEq(guardOf(app).fails, 5, 'fails unchanged while locked');
      logs = intrusionsOf(app);
      assertEq(logs[logs.length - 1].r, 'locked', 'blocked attempt logged as locked');
      assertEq(app.byId('calcMain').textContent, PIN, 'locked attempt still shows calculator value');

      // 쿨다운 만료(시간 경과 시뮬레이션) 후 올바른 PIN → 성공, 실패 카운트 초기화
      clearLockout(app);
      assertEq(await app.unlockWithPin(PIN), true, 'correct PIN after cooldown expires unlocks');
      g = guardOf(app);
      assertEq(g.fails, 0, 'successful unlock resets failure counter');

      // 임계값 6/7/8/9회 (잠금 만료 시뮬레이션 반복)
      app.lock();
      let expectedFails = 0;
      const cdExpect = { 5: 30, 6: 30, 7: 120, 8: 120, 9: 600 };
      for (let i = 1; i <= 9; i++) {
        if (guardOf(app).lockUntil > Date.now()) clearLockout(app);
        await attemptWrong(app, '222222', ++expectedFails);
        const gg = guardOf(app);
        assertEq(gg.fails, i, 'threshold loop fails=' + i);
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
      await attemptWrong(app, '333333', 10);
      assertEq(headersOf(app).length, 2, '10th failure with auto-wipe OFF keeps headers');
      assert((await app.dumpStorage()).idb.length > 0, 'auto-wipe OFF keeps encrypted items');
      assertEq(app.errors.length, 0, 'no runtime errors in wrong-PIN test');
    } finally { app.cleanup(); }
  });

  await test('3b. 연속 10회 실패 자동 소거 옵션 ON → 헤더·암호문·로그 완전 삭제', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      await app.addNote('소거 대상 메모', 'WIPE_ME_12345');
      app.switchTab('security');
      await waitFor(() => app.byId('wipeToggle'), 3000, 'wipe toggle');
      app.byId('wipeToggle').checked = true;
      app.byId('wipeToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await waitFor(() => {
        const o = JSON.parse(app.window.localStorage.getItem('av_opt') || '{}');
        return o.wipeReal === true;
      }, 5000, 'wipe option persisted while locked');
      assertEq(app.byId('wipeToggle').checked, true, 'toggle checked');
      app.lock();
      for (let i = 1; i <= 9; i++) {
        if (guardOf(app).lockUntil > Date.now()) clearLockout(app);
        await attemptWrong(app, '444444', i);
      }
      clearLockout(app);
      app.clickKey('AC'); app.typeDigits('444444'); app.clickKey('=');
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') === null, 10000, 'headers wiped after 10th failure');
      assertEq(app.window.localStorage.getItem('av_guard'), null, 'guard wiped');
      assertEq(app.window.localStorage.getItem('av_intr'), null, 'intrusion log wiped');
      assertEq(app.window.localStorage.getItem('av_opt'), null, 'opt wiped');
      const dump = await app.dumpStorage();
      assertEq(dump.idb.length, 0, 'all encrypted IDB records wiped');
      assertEq(Object.keys(dump.local).length, 0, 'localStorage empty after auto-wipe');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'stays on calculator after auto-wipe');
      assertEq(app.errors.length, 0, 'no runtime errors in auto-wipe test');
    } finally { app.cleanup(); }
  });

  /* ---------- 4. 미끼 금고 격리 + 복구 코드 ---------- */
  await test('4. 미끼 금고(Duress PIN) 완전 격리 및 복구 코드', async () => {
    const app = bootApp();
    try {
      await waitFor(() => app.byId('setupRecoveryCode'), 5000, 'setup recovery code');
      const recoveryCode = app.byId('setupRecoveryCode').textContent.trim();
      assert(/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(recoveryCode), 'recovery code format XXXX-XXXX-XXXX-XXXX');
      await app.createVault(PIN);
      const REAL_BODY = 'REAL_SECRET_BODY_aaa111';
      await app.addNote('진짜 금고 비밀', REAL_BODY);
      const DECOY_PIN = '739251';
      app.switchTab('security');
      await waitFor(() => app.byId('decoyPin'), 3000, 'decoy form');
      app.setValue(app.byId('decoyPin'), DECOY_PIN);
      app.setValue(app.byId('decoyPin2'), DECOY_PIN);
      app.clickEl(app.byId('decoyCreateBtn'));
      await waitFor(() => headersOf(app).length === 3, 10000, 'decoy header created');
      await waitFor(() => app.byId('decoyChangeBtn'), 5000, 'decoy configured status');
      const headers = headersOf(app);
      const salts = new Set(headers.map(h => h.salt));
      assertEq(salts.size, 3, 'real PIN / recovery / decoy all use independent salts');
      assertEq(app.byId('decoyMsg').textContent.includes('설정') || app.byId('vaultMain').textContent.includes('미끼 금고가 설정'), true, 'decoy configured status shown');

      // 실제 금고에는 진짜 메모만
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('진짜 금고 비밀'), 'real vault lists real note');
      assert(!app.byId('vaultMain').textContent.includes('장보기 메모'), 'real vault does not list decoy notes');

      // 미끼 PIN으로 잠금 해제 → 위장 금고가 열림
      app.lock();
      assertEq(await app.unlockWithPin(DECOY_PIN), true, 'decoy PIN unlocks');
      await waitFor(() => app.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'decoy note visible');
      const decoyText = app.byId('vaultMain').textContent;
      assert(decoyText.includes('장보기 메모') && decoyText.includes('집 메모'), 'decoy vault shows seeded decoy notes');
      assert(!decoyText.includes('진짜 금고 비밀') && !decoyText.includes(REAL_BODY), 'decoy vault NEVER reveals real note');
      app.switchTab('photos');
      await waitFor(() => app.document.querySelectorAll('.photo-thumb').length === 1, 3000, 'decoy photo');
      app.switchTab('files');
      assert(!app.byId('vaultMain').textContent.includes('top-secret') && app.byId('vaultMain').textContent.includes('저장된 파일이 없'), 'decoy vault has no real files');

      // 독립 암호학 검증: PIN별 파생 키가 서로의 암호문을 복호화할 수 없어야 함
      app.lock();
      const realMap = await cryptoMapForPin(app, PIN);
      const decoyMap = await cryptoMapForPin(app, DECOY_PIN);
      assert(!!realMap && !!decoyMap, 'both PINs derive valid headers independently');
      assertEq(realMap.meta.kindId, 'real', 'real PIN header -> kindId real');
      assertEq(decoyMap.meta.kindId, 'decoy', 'decoy PIN header -> kindId decoy');
      assert(realMap.meta.dek !== decoyMap.meta.dek, 'real and decoy have different data encryption keys');
      assertEq(realMap.decrypted.length, 2, 'real key decrypts exactly 2 records (settings + real note)');
      assertEq(decoyMap.decrypted.length, 4, 'decoy key decrypts exactly 4 records (settings + 2 notes + photo)');
      assert(realMap.decrypted.some(o => o.kind === 'note' && o.body === REAL_BODY), 'real key yields real note plaintext');
      assert(!decoyMap.decrypted.some(o => o.body === REAL_BODY), 'decoy key cannot decrypt real note (GCM auth fail)');
      assert(decoyMap.decrypted.some(o => o.kind === 'note' && o.title === '장보기 메모'), 'decoy key yields decoy notes');
      assert(!realMap.decrypted.some(o => o.title === '장보기 메모'), 'real key cannot decrypt decoy records');

      // 다시 실제 PIN → 실제 금고
      assertEq(await app.unlockWithPin(PIN), true, 'real PIN still unlocks real vault');
      assert(app.byId('vaultMain').textContent.includes('진짜 금고 비밀'), 'real vault shows real note again');
      app.lock();

      // 복구 코드: 잘못된 코드 거부 → 올바른 코드로 실제 금고 열림
      const display = app.byId('calcDisplay');
      display.dispatchEvent(new app.window.MouseEvent('mousedown', { bubbles: true }));
      await waitFor(() => app.byId('recoveryInput'), 3000, 'recovery modal after long-press');
      app.setValue(app.byId('recoveryInput'), 'AAAA-BBBB-CCCC-DDDD');
      app.clickEl(app.byId('recoverySubmitBtn'));
      await waitFor(() => app.byId('recoveryError').textContent.length > 0, 8000, 'wrong recovery code rejected');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'wrong recovery code does not unlock');
      app.setValue(app.byId('recoveryInput'), recoveryCode);
      app.clickEl(app.byId('recoverySubmitBtn'));
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 10000, 'recovery code unlocks');
      assert(app.byId('vaultMain').textContent.includes('진짜 금고 비밀'), 'recovery code opens real vault');
      assert(!app.byId('vaultMain').textContent.includes('장보기 메모'), 'recovery code opens real vault (not decoy)');
      assertEq(app.errors.length, 0, 'no runtime errors in decoy/recovery test');
    } finally { app.cleanup(); }
  });

  await test('4b. 마스터 PIN 변경·미끼 PIN 변경 후 새 PIN만 유효, 복구 코드 유지', async () => {
    const app = bootApp();
    try {
      await waitFor(() => app.byId('setupRecoveryCode'), 5000, 'setup recovery code');
      const recoveryCode = app.byId('setupRecoveryCode').textContent.trim();
      await app.createVault(PIN);
      await app.addNote('PIN 변경 테스트', 'PINCHANGE_SECRET_777');
      const saltBefore = headersOf(app)[0].salt;
      app.switchTab('security');
      await waitFor(() => app.byId('pinNew'), 3000, 'pin change form');
      app.setValue(app.byId('pinNew'), '815327');
      app.setValue(app.byId('pinNew2'), '815327');
      app.clickEl(app.byId('pinChangeBtn'));
      await waitFor(() => app.byId('pinChangeMsg').textContent.includes('변경했습니다'), 10000, 'master pin changed');
      assert(headersOf(app)[0].salt !== saltBefore, 'master PIN re-wrapped with a new random salt');
      assertEq(headersOf(app).length, 2, 'header count unchanged after PIN change');
      app.setValue(app.byId('pinNew'), '815327'); app.setValue(app.byId('pinNew2'), '815327');
      // duplicate PIN guard: set same PIN again (already in use) -> rejected
      app.clickEl(app.byId('pinChangeBtn'));
      await waitFor(() => app.byId('pinChangeMsg').textContent.includes('이미 사용 중'), 10000, 'duplicate pin rejected');
      assert(app.byId('pinChangeMsg').textContent.includes('이미 사용 중'), 'changing to an existing PIN is rejected');
      // decoy create + change
      await waitFor(() => app.byId('decoyPin'), 3000, 'decoy form');
      app.setValue(app.byId('decoyPin'), '739251');
      app.setValue(app.byId('decoyPin2'), '739251');
      app.clickEl(app.byId('decoyCreateBtn'));
      await waitFor(() => headersOf(app).length === 3, 10000, 'decoy created');
      await waitFor(() => app.byId('decoyChangeBtn'), 5000, 'decoy change form');
      app.setValue(app.byId('decoyCurPin'), '739251');
      app.setValue(app.byId('decoyNewPin'), '602814');
      app.setValue(app.byId('decoyNewPin2'), '602814');
      app.clickEl(app.byId('decoyChangeBtn'));
      await waitFor(() => app.byId('decoyMsg').textContent.includes('변경했습니다'), 10000, 'decoy pin changed');

      // old master PIN fails, new master PIN works
      app.lock();
      await attemptWrong(app, PIN, 1);
      clearLockout(app);
      assertEq(await app.unlockWithPin('815327'), true, 'new master PIN unlocks');
      assert(app.byId('vaultMain').textContent.includes('PIN 변경 테스트'), 'real data intact after PIN change');
      app.lock();
      // old decoy PIN fails, new decoy PIN opens decoy vault
      await attemptWrong(app, '739251', 1);
      clearLockout(app);
      assertEq(await app.unlockWithPin('602814'), true, 'new decoy PIN unlocks');
      await waitFor(() => app.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'decoy vault content');
      assert(!app.byId('vaultMain').textContent.includes('PIN 변경 테스트'), 'decoy vault isolated from real note');
      app.lock();
      // recovery code still wraps the same DEK -> still opens real vault
      app.byId('calcDisplay').dispatchEvent(new app.window.MouseEvent('mousedown', { bubbles: true }));
      await waitFor(() => app.byId('recoveryInput'), 3000, 'recovery modal');
      app.setValue(app.byId('recoveryInput'), recoveryCode);
      app.clickEl(app.byId('recoverySubmitBtn'));
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 10000, 'recovery after pin change');
      assert(app.byId('vaultMain').textContent.includes('PIN 변경 테스트'), 'recovery code still opens real vault after PIN change');
      assertEq(app.errors.length, 0, 'no runtime errors in PIN change test');
    } finally { app.cleanup(); }
  });

  /* ---------- 5. 자동 잠금 ---------- */
  await test('5. 백그라운드 전환(visibilitychange)·유휴 타임아웃·pagehide 자동 잠금 및 키 폐기', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      await app.addNote('자동잠금 메모', 'AUTOLOCK_SECRET_555');
      // 상세 모달을 열어 둔 상태에서 백그라운드 전환
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'detail modal open');
      Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => true });
      app.document.dispatchEvent(new app.window.Event('visibilitychange'));
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'visibilitychange(hidden) locks vault');
      assert(app.isVisible('calcScreen'), 'returns to calculator after background');
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'decrypted DOM wiped from vaultMain');
      assert(app.byId('modalRoot').classList.contains('hidden'), 'open detail modal closed & wiped on lock');
      assertEq(app.byId('modalRoot').childNodes.length, 0, 'modal DOM wipe');
      assertEq(app.byId('calcMain').textContent, '0', 'calculator reset to 0 after lock');
      Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => false });
      app.document.dispatchEvent(new app.window.Event('visibilitychange'));
      assert(!app.isVisible('vaultScreen') || app.byId('vaultScreen').classList.contains('hidden'), 'still on calculator after visible again');
      // 다시 열림 확인
      assertEq(await app.unlockWithPin(PIN), true, 're-unlock works after visibility auto-lock');
      app.lock();

      // 유휴 타임아웃: 30초 설정 후 시간 경과 시뮬레이션
      assertEq(await app.unlockWithPin(PIN), true, 'unlock for idle test');
      app.switchTab('security');
      await waitFor(() => app.byId('idleSelect'), 3000, 'idle select');
      app.byId('idleSelect').value = '30';
      app.byId('idleSelect').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await waitFor(() => app.byId('idleSelect') && JSON.stringify(app.byId('vaultMain').textContent).length > 0, 1000, 'idle set');
      await sleep(300);
      const realNow = Date.now.bind(Date);
      const offset = 31000;
      app.window.Date.now = () => realNow() + offset;
      await waitFor(() => app.byId('vaultScreen').classList.contains('hidden'), 3000, 'idle timeout lock');
      app.window.Date.now = realNow;
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'idle timeout locks to calculator');
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'decrypted DOM wiped on idle lock');

      // pagehide
      assertEq(await app.unlockWithPin(PIN), true, 'unlock for pagehide test');
      app.window.dispatchEvent(new app.window.Event('pagehide'));
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'pagehide locks vault');
      // 데이터는 그대로 (키만 폐기)
      assertEq(await app.unlockWithPin(PIN), true, 'data intact after multiple auto-locks');
      assert(app.byId('vaultMain').textContent.includes('자동잠금 메모'), 'note still decryptable after locks');
      assertEq(app.errors.length, 0, 'no runtime errors in auto-lock test');
    } finally { app.cleanup(); }
  });

  /* ---------- 6. XSS ---------- */
  await test('6. XSS 페이로드 무해화 (메모·파일명·파일내용·사진파일명)', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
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

  /* ---------- 7. 암호화 백업 export → reset → import ---------- */
  await test('7. 암호화 백업(.aegisvault) 내보내기 → 초기화 → 가져오기 복원', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      const BACKUP_BODY = 'BACKUP_SECRET_BODY_zzz999';
      await app.addNote('백업 테스트 메모', BACKUP_BODY);
      await app.addPhoto(app.makeFile('backup-photo.png', 'image/png', makeTinyPng()));
      await app.addFile(app.makeFile('backup-doc.txt', 'text/plain', 'BACKUP_FILE_CONTENT_424242'));
      // 미끼 금고도 함께 백업되는지
      const DECOY_PIN2 = '739251';
      app.switchTab('security');
      await waitFor(() => app.byId('decoyPin'), 3000, 'decoy form');
      app.setValue(app.byId('decoyPin'), DECOY_PIN2);
      app.setValue(app.byId('decoyPin2'), DECOY_PIN2);
      app.clickEl(app.byId('decoyCreateBtn'));
      await waitFor(() => headersOf(app).length === 3, 10000, 'decoy created for backup');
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
      assertEq(bundle.headers.length, 3, 'backup carries all 3 opaque headers (real/recovery/decoy)');
      assertEq(bundle.items.length, 8, 'backup carries all 8 encrypted records (4 real + 4 decoy)');
      assertEq(Object.keys(bundle.headers[0]).sort().join(','), 'ct,it,iv,kdf,salt', 'header fields = ct/it/iv/kdf/salt only');
      assertEq(Object.keys(bundle.items[0]).sort().join(','), 'ct,id,iv', 'item fields = id/iv/ct only');
      for (const secret of [BACKUP_BODY, '백업 테스트 메모', 'backup-photo.png', 'backup-doc.txt', 'BACKUP_FILE_CONTENT_424242', PIN, DECOY_PIN2]) {
        assert(!backupText.includes(secret), 'backup file contains NO plaintext: ' + secret);
      }
      sharedBackupBundle = bundle;

      // 초기화 (reset)
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'confirm reset modal');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.byId('setupPin'), 8000, 'setup modal after reset');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'reset removed headers');
      assertEq((await app.dumpStorage()).idb.length, 0, 'reset cleared IDB');

      // 잘못된 백업 파일 거부
      app.clickEl(app.byId('setupRestore'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'restore picker');
      app.setPickerFile(app.makeFile('bad.aegisvault', 'application/json', '{"format":"evil","version":1,"headers":[]}'));
      await waitFor(() => app.toastText().includes('유효한'), 4000, 'invalid backup rejected');
      assert(!!app.byId('setupPin'), 'setup modal still open after invalid backup');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'invalid backup did not write headers');

      // 올바른 백업 가져오기
      app.clickEl(app.byId('setupRestore'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'restore picker 2');
      app.setPickerFile(app.makeFile('aegis-backup.aegisvault', 'application/json', backupText));
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') && JSON.parse(app.window.localStorage.getItem('av_hdrs')).list.length === 3, 8000, 'headers restored');
      await waitFor(() => !app.byId('setupPin'), 5000, 'setup modal closed after import');
      await waitFor(async () => {
        const d = await app.dumpStorage();
        return d.idb.length === 8;
      }, 8000, 'items restored');
      assertEq(app.isVisible('calcScreen'), true, 'after import returns to calculator');

      // 원래 PIN으로 열기 → 데이터 복원 확인
      assertEq(await app.unlockWithPin(PIN), true, 'unlock restored vault with original PIN');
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
      app.lock();
      assertEq(await app.unlockWithPin(DECOY_PIN2), true, 'restored decoy PIN unlocks');
      await waitFor(() => app.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'restored decoy notes');
      assertEq(app.errors.length, 0, 'no runtime errors in backup test');
    } finally { app.cleanup(); }
  });

  /* ---------- 8. APK · Android 정적 검증 ---------- */
  await test('8. Android FLAG_SECURE·APK 서명·패키지·내장 index.html 해시 일치', async () => {
    const mainJava = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/java/com/aegisvault/app/MainActivity.java'), 'utf8');
    assert(mainJava.includes('WindowManager.LayoutParams.FLAG_SECURE'), 'MainActivity.java references FLAG_SECURE');
    assert(/getWindow\(\)\.setFlags\(\s*WindowManager\.LayoutParams\.FLAG_SECURE,\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*\)/.test(mainJava), 'MainActivity applies FLAG_SECURE in setFlags');
    assert(mainJava.includes('protected void onCreate') || mainJava.includes('public void onCreate') || mainJava.includes('void onCreate'), 'FLAG_SECURE applied in onCreate');
    assert(mainJava.includes('public void onResume'), 'FLAG_SECURE re-applied onResume');
    const manifest = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/AndroidManifest.xml'), 'utf8');
    assert(manifest.includes('android:allowBackup="false"'), 'Manifest disables adb/cloud backup');
    assert(!manifest.includes('android.permission.INTERNET'), 'Manifest requests NO INTERNET permission (fully offline)');
    const strings = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values/strings.xml'), 'utf8');
    assert(strings.includes('<string name="app_name">계산기</string>'), 'launcher app_name = 계산기');
    assert(strings.includes('<string name="title_activity_main">계산기</string>'), 'activity label = 계산기');
    const gradle = fs.readFileSync(path.join(PROJECT, 'android/app/build.gradle'), 'utf8');
    assert(gradle.includes('applicationId "com.aegisvault.app"'), 'applicationId com.aegisvault.app');
    assert(gradle.includes('versionName "1.0.1"'), 'versionName 1.0.1');
    assert(gradle.includes('versionCode 2'), 'versionCode 2');
    const capCfg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'capacitor.config.json'), 'utf8'));
    assertEq(capCfg.appId, 'com.aegisvault.app', 'capacitor appId');
    assertEq(capCfg.appName, '계산기', 'capacitor appName 계산기');
    assertEq(capCfg.webDir, 'www', 'capacitor webDir');

    // HTML 정적 보안 검사 (외부 의존성 0)
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(!/https?:\/\//.test(html), 'index.html has ZERO external http(s) URLs (no CDN)');
    assert(html.includes("default-src 'none'"), 'strict CSP meta present (default-src none)');
    assert(html.includes("connect-src 'none'"), 'CSP blocks network connections');
    assert(html.includes("object-src 'none'"), 'CSP blocks plugins/objects');
    assert(html.includes('PBKDF2') && html.includes('310000') && html.includes('AES-GCM'), 'PBKDF2 310,000 + AES-GCM in code');
    assert(!/<script[^>]+src=/i.test(html), 'no external script src');

    // APK checks
    const apkPath = path.join(PROJECT, 'apk/stealth-vault-v1.0.1.apk');
    assert(fs.existsSync(apkPath), 'APK exists at project apk/ path: ' + apkPath);
    const dlApk = '/workspace/downloads/프라이빗-숨김-금고-테스트-v1.0.1.apk';
    assert(fs.existsSync(dlApk), 'APK exists at downloads path');
    const sha = (p) => cp.execSync('sha256sum "' + p + '"').toString().split(' ')[0];
    assertEq(sha(apkPath), sha(dlApk), 'project APK and downloads APK are byte-identical');
    const bt = path.join('/workspace/.toolchain/android-sdk/build-tools/34.0.0');
    const envJ = Object.assign({}, process.env, { JAVA_HOME: '/workspace/.toolchain/jdk', PATH: '/workspace/.toolchain/jdk/bin:' + process.env.PATH });
    const verify = cp.execSync(path.join(bt, 'apksigner') + ' verify --verbose --print-certs "' + apkPath + '" 2>&1', { env: envJ }).toString();
    assert(verify.includes('Verifies'), 'apksigner verify: Verifies');
    assert(/Verified using v1 scheme \(JAR signing\): true|Verified using v2 scheme/.test(verify), 'apksigner reports v1/v2 scheme verified');
    const badging = cp.execSync(path.join(bt, 'aapt') + ' dump badging "' + apkPath + '" 2>&1', { env: envJ }).toString();
    assert(badging.includes("package: name='com.aegisvault.app' versionCode='2' versionName='1.0.1'"), 'aapt badging package/version correct');
    assert(badging.includes("application-label:'계산기'"), "aapt badging application-label = '계산기'");
    assert(!badging.includes("uses-permission: name='android.permission.INTERNET'"), 'APK requests no INTERNET permission');
    // embedded index.html hash vs www/index.html
    const wwwHash = sha(HTML_PATH);
    const py = 'import zipfile,hashlib; z=zipfile.ZipFile(' + JSON.stringify(apkPath) + '); d=z.read("assets/public/index.html"); print(hashlib.sha256(d).hexdigest(), len(d))';
    const embeddedOut = cp.execFileSync('python3', ['-c', py]).toString().trim().split(' ');
    assertEq(embeddedOut[0], wwwHash, 'APK assets/public/index.html SHA-256 == www/index.html');
    assertEq(parseInt(embeddedOut[1], 10), fs.statSync(HTML_PATH).size, 'APK embedded index.html size matches www/index.html');
    // APK 내부에 평문 PIN/메모 없음 (www/index.html에는 코드만)
    assert(verify.includes('Signer #1 certificate SHA-256 digest:'), 'apksigner certificate SHA-256 digest present');
    assert(/Verified using v1 scheme \(JAR signing\): true/.test(verify) && /Verified using v2 scheme \(APK Signature Scheme v2\): true/.test(verify), 'APK signed with both v1 and v2 schemes');
  });

  /* ---------- 9. 3x3 pattern lock: register, zero-plaintext, triggers, drag unlock ---------- */
  await test('9. 3×3 패턴 등록·저장소 평문 0바이트·= 길게 누르기·패턴 드래그 복호화·비밀 수식 트리거·비밀번호 전환', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      const NOTE_TITLE = '패턴 테스트 비밀 메모';
      const NOTE_BODY = 'PATTERN_SECRET_BODY_e4b7';
      await app.addNote(NOTE_TITLE, NOTE_BODY);
      const PAT = [0, 1, 2, 5, 8];
      const PAT_STR = '0-1-2-5-8';

      // 등록 1차: 3점 패턴은 최소 4점 규칙으로 거부
      app.switchTab('security');
      await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern setup pad');
      drawPattern(app, [0, 1, 2], { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('4개 이상'), 3000, 'min 4 dots rejected');
      assert(headersOf(app).length === 2, '3-dot pattern not registered (headers still 2)');
      assertEq(ptnOf(app), null, 'no pattern count entry for rejected short pattern');

      // 정상 등록: 두 번 그려 확인
      drawPattern(app, PAT, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'confirm stage');
      drawPattern(app, PAT, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternChangeBtn'), 12000, 'pattern registered UI');
      assert(app.byId('patternRemoveBtn'), 'pattern remove button shown when registered');

      // 헤더 구조: pin + recovery + pattern = 3, 각기 독립 랜덤 salt/IV, 저장 필드는 불투명 5개뿐
      const headers = headersOf(app);
      assertEq(headers.length, 3, 'headers = pin + recovery + pattern (3)');
      const salts = new Set(headers.map(h => h.salt));
      const ivs = new Set(headers.map(h => h.iv));
      assertEq(salts.size, 3, 'pattern header has its own random salt');
      assertEq(ivs.size, 3, 'pattern header has its own random IV');
      for (const h of headers) {
        assertEq(h.kdf, 'PBKDF2-SHA256', 'all headers kdf PBKDF2-SHA256');
        assertEq(h.it, 310000, 'pattern header iterations = 310,000');
        assertEq(Object.keys(h).sort().join(','), 'ct,it,iv,kdf,salt', 'header fields are opaque (no pattern stored)');
        assertEq(b64(h.salt).length, 16, 'pattern header salt = 16 bytes');
        assertEq(b64(h.iv).length, 12, 'pattern header iv = 12 bytes');
      }
      assertEq(ptnOf(app).count, 1, 'av_ptn pattern count = 1');

      // 저장소 평문 0바이트: 패턴 문자열·변형·base64 인코딩 모두 부재
      const dump = await app.dumpStorage();
      const hay = app.storageSearchText(dump);
      const patVariants = [PAT_STR, '0-1-2-5', '0,1,2,5,8', '01258', Buffer.from(PAT_STR, 'utf8').toString('base64'), Buffer.from('01258', 'utf8').toString('base64')];
      for (const v of patVariants) assert(!hay.includes(v), 'raw storage does NOT contain pattern plaintext/encoding: ' + v);
      assert(!JSON.stringify(dump.local).includes(PAT_STR), 'localStorage has no pattern string');
      assert(!localStorageKeyNames(dump).toLowerCase().includes('pattern'), 'no pattern-named localStorage key exposes pattern data');

      // 잠금 → = 길게 누르기 → 패턴 패드 기본 표시 + [비밀번호로 풀기] 전환 버튼
      app.lock();
      await longPressEquals(app);
      assert(!app.byId('lockScreen').classList.contains('hidden'), 'long-press = opens lock screen');
      assert(!app.byId('patternPane').classList.contains('hidden'), 'pattern pad shown by default when pattern registered');
      assert(app.byId('pinPane').classList.contains('hidden'), 'PIN pad hidden by default');
      assertEq(app.byId('lockModeToggle').textContent, '비밀번호로 풀기', 'toggle button says 비밀번호로 풀기');
      assertEq(app.byId('calcMain').textContent, '0', 'long-press = does not evaluate as calculator equals');
      app.clickEl(app.byId('lockModeToggle'));
      assert(app.byId('patternPane').classList.contains('hidden') && !app.byId('pinPane').classList.contains('hidden'), 'toggle switches to PIN pad');
      assertEq(app.byId('lockModeToggle').textContent, '패턴으로 풀기', 'toggle text flips to 패턴으로 풀기');
      app.clickEl(app.byId('lockModeToggle'));
      assert(!app.byId('patternPane').classList.contains('hidden'), 'toggle back to pattern pad');

      // 패턴 숨기기(선 안 보이기) 토글 옵션
      app.byId('hideLineToggle').checked = true;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(uiPrefOf(app).hidePatternLine, true, 'hide-line option persisted ON');
      app.byId('hideLineToggle').checked = false;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(app.window.localStorage.getItem('av_ui'), null, 'hide-line option OFF clears preference');

      // 오패턴 1회 → 거부·공유 카운트·침입 로그(점 개수만)
      drawPattern(app, [0, 3, 6, 7]);
      await waitFor(() => guardOf(app).pfails === 1, 8000, 'pfails=1');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'wrong pattern does not unlock');
      assert(!app.byId('lockScreen').classList.contains('hidden'), 'lock screen stays open after wrong pattern');
      let g = guardOf(app);
      assertEq(g.fails, 1, 'wrong pattern increments shared fail counter');
      assertEq(g.fails, g.pfails, 'shared fails and pfails in sync');
      assertEq(g.lockUntil, 0, 'no cooldown on first wrong pattern');
      let intr = intrusionsOf(app);
      assertEq(intr[intr.length - 1].r, 'pfail', 'wrong pattern logged as pfail');
      assertEq(intr[intr.length - 1].len, 4, 'pattern log stores dot count only');
      assertEq(Object.keys(intr[intr.length - 1]).sort().join(','), 'len,r,t', 'pattern log fields = t/len/r only');
      assert(!JSON.stringify(intr).includes('0-3-6-7'), 'intrusion log never stores the pattern');
      assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'lock screen shows mismatch notice');

      // 올바른 패턴 드래그 → 손 떼면 즉시 검증·복호화
      drawPattern(app, PAT);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'vault opens via pattern');
      assert(app.byId('lockScreen').classList.contains('hidden'), 'lock screen closed after pattern unlock');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'note title decrypted after pattern unlock');
      g = guardOf(app);
      assertEq(g.fails, 0, 'pattern success resets shared failure counter');
      assertEq(g.pfails, 0, 'pattern success resets pattern failure counter');

      // 독립 암호학 검증: pattern KEK(별도 salt, PBKDF2 310,000)가 같은 DEK를 래핑
      app.lock();
      const dump2 = await app.dumpStorage();
      const headers2 = JSON.parse(dump2.local.av_hdrs).list;
      let patMeta = null;
      let patHdrIdx = -1;
      for (let hi = 0; hi < headers2.length; hi++) {
        const h = headers2[hi];
        try {
          const baseKey = await subtle.importKey('raw', enc.encode(PAT_STR), 'PBKDF2', false, ['deriveKey']);
          const kek = await subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(b64(h.salt)), iterations: h.it, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
          const pt = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b64(h.iv)) }, kek, new Uint8Array(b64(h.ct)));
          patMeta = JSON.parse(dec.decode(pt));
          patHdrIdx = hi;
          break;
        } catch (e) { /* not the pattern header */ }
      }
      assert(!!patMeta, 'pattern KEK (derived from "0-1-2-5-8" with own salt, 310k) decrypts its header');
      assertEq(patMeta.type, 'pattern', 'pattern header payload type = pattern');
      assertEq(patMeta.kindId, 'real', 'pattern header kindId = real');
      assertEq(patMeta.magic, 'AEGIS_VAULT_V1', 'pattern header payload magic');
      assertEq(patMeta.dek.length, 44, 'pattern header wraps the same 32-byte DEK (base64)');
      const pinMap = await cryptoMapForPin(app, PIN);
      assertEq(pinMap.meta.dek, patMeta.dek, 'pattern KEK and master PIN KEK wrap the SAME DEK');
      // 같은 DEK로 실제 아이템 복호화 가능
      const dekKey = await subtle.importKey('raw', new Uint8Array(b64(patMeta.dek)), { name: 'AES-GCM' }, false, ['decrypt']);
      let foundNote = false;
      for (const rec of dump2.idb) {
        try {
          const pt = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(Buffer.from(rec.ivB64, 'base64')) }, dekKey, new Uint8Array(Buffer.from(rec.ctB64, 'base64')));
          const obj = JSON.parse(dec.decode(pt));
          if (obj.kind === 'note' && obj.body === NOTE_BODY) foundNote = true;
        } catch (e) {}
      }
      assert(foundNote, 'pattern-wrapped DEK decrypts vault records (note plaintext intact)');
      // 다른 패턴("0-1-2-5-6")으로는 어떤 헤더도 열리지 않음
      let otherOpened = false;
      for (const h of headers2) {
        try {
          const baseKey = await subtle.importKey('raw', enc.encode('0-1-2-5-6'), 'PBKDF2', false, ['deriveKey']);
          const kek = await subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(b64(h.salt)), iterations: h.it, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
          await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b64(h.iv)) }, kek, new Uint8Array(b64(h.ct)));
          otherOpened = true;
        } catch (e) {}
      }
      assert(!otherOpened, 'different pattern cannot decrypt any header');
      assert(patHdrIdx >= 0, 'pattern header located at an index');

      // 마스터 PIN 직접 입력(=) 잠금 해제는 패턴 등록 후에도 유지
      assertEq(await app.unlockWithPin(PIN), true, 'PIN direct unlock still works with pattern registered');

      // 비밀 수식 트리거 설정
      app.switchTab('security');
      await waitFor(() => app.byId('triggerInput'), 3000, 'trigger form');
      app.setValue(app.byId('triggerInput'), '815327');
      app.clickEl(app.byId('triggerSetBtn'));
      await waitFor(() => app.byId('triggerMsg').textContent.includes('숫자만으로는'), 3000, 'numeric-only trigger rejected');
      assertEq(trigOf(app), null, 'numeric-only trigger not stored');
      app.setValue(app.byId('triggerInput'), '12345');
      app.clickEl(app.byId('triggerSetBtn'));
      await sleep(100);
      assertEq(trigOf(app), null, 'plain number trigger rejected');
      app.setValue(app.byId('triggerInput'), '12+34');
      app.clickEl(app.byId('triggerSetBtn'));
      await waitFor(() => trigOf(app) && trigOf(app).hash && trigOf(app).hash.length === 64, 4000, 'trigger stored');
      const trig = trigOf(app);
      assert(b64(trig.salt).length === 16, 'trigger has a random 16-byte salt');
      assertEq(Object.keys(trig).sort().join(','), 'hash,salt,v', 'trigger record fields = hash/salt/v only');
      assert(/^[0-9a-f]{64}$/.test(trig.hash) && !app.window.localStorage.getItem('av_trig').includes('12+34'), 'trigger stores only salted SHA-256 hash (no formula plaintext)');
      assertEq(app.byId('triggerInput').value, '', 'trigger input cleared after saving');

      // 잘못된 수식 + = 는 잠금 화면을 열지 않음
      app.lock();
      app.clickKey('AC');
      for (const k of '12+35') app.clickKey(k);
      app.clickKey('=');
      await sleep(250);
      assert(app.byId('lockScreen').classList.contains('hidden'), 'non-matching formula does not open lock screen');
      assertEq(app.byId('calcMain').textContent, '47', 'non-matching formula evaluates as normal calculator');

      // 설정한 비밀 수식 + = → 계산기 결과 표시(위장 유지) + 잠금 화면(패턴 기본)
      app.clickKey('AC');
      for (const k of '12+34') app.clickKey(k);
      app.clickKey('=');
      await waitFor(() => !app.byId('lockScreen').classList.contains('hidden'), 4000, 'lock screen via secret formula');
      assertEq(app.byId('calcMain').textContent, '46', 'secret formula still evaluates on calculator (disguise)');
      assert(!app.byId('patternPane').classList.contains('hidden'), 'secret formula opens pattern pad first');

      // [비밀번호로 풀기] → PIN 패드로 마스터 PIN 해제
      app.clickEl(app.byId('lockModeToggle'));
      assert(!app.byId('pinPane').classList.contains('hidden'), 'PIN pad shown after toggle');
      for (const ch of PIN) app.clickEl(app.document.querySelector('.pin-key[data-pkey="' + ch + '"]'));
      assertEq(app.byId('pinDots').textContent, '●●●●●●', 'PIN pad masks 6 digits');
      app.clickEl(app.document.querySelector('.pin-key[data-pkey="ok"]'));
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'vault opens via lock-screen PIN pad');
      assert(app.byId('lockScreen').classList.contains('hidden'), 'lock screen closed after PIN fallback');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'note visible after PIN pad unlock');
      assertEq(guardOf(app).fails, 0, 'successful PIN pad unlock resets fail counters');
      assertEq(app.errors.length, 0, 'no runtime errors in pattern flow test');
    } finally { app.cleanup(); }
  });

  /* ---------- 10. wrong pattern x5 -> pattern lock, shared cooldown, master PIN fallback ---------- */
  await test('10. 오패턴 5회 연속 → 패턴 일시 잠금·공유 쿨다운·마스터 비밀번호 폴백 해제·패턴 재사용', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      const NOTE_TITLE = '패턴 잠금 테스트 메모';
      await app.addNote(NOTE_TITLE, 'PATTERN_LOCK_SECRET_91d2');
      const PAT = [0, 1, 2, 5, 8];
      const WRONG = [0, 3, 6, 7];
      await registerPatternViaUI(app, PAT);
      app.lock();
      await longPressEquals(app);
      assert(!app.byId('patternPane').classList.contains('hidden'), 'pattern pad default when locked');

      // 5회 연속 오패턴
      for (let i = 1; i <= 5; i++) {
        if (guardOf(app).lockUntil > Date.now()) clearLockout(app);
        drawPattern(app, WRONG);
        if (i < 5) {
          await waitFor(() => guardOf(app).pfails === i, 8000, 'pfails=' + i);
          const gg = guardOf(app);
          assertEq(gg.fails, i, 'shared fails=' + i + ' after pattern failure ' + i);
          assertEq(gg.fails, gg.pfails, 'fails and pfails in sync at ' + i);
          assert(!gg.lockUntil || gg.lockUntil < Date.now(), 'no cooldown before 5th pattern failure');
        } else {
          await waitFor(() => guardOf(app).patternLockUntil > Date.now(), 8000, 'pattern locked after 5th failure');
        }
      }
      let g = guardOf(app);
      assertEq(g.fails, 5, '5th pattern failure counts toward shared fails (5)');
      const cd5 = g.lockUntil - Date.now();
      assert(cd5 > 25000 && cd5 <= 30000, '5th pattern failure triggers shared 30s cooldown (got ' + cd5 + 'ms)');
      const plock = g.patternLockUntil - Date.now();
      assert(plock > 4.5 * 60 * 1000 && plock <= 5 * 60 * 1000, '5th pattern failure locks pattern ~5 minutes (got ' + plock + 'ms)');
      assertEq(g.pfails, 0, 'pattern fail streak resets when pattern lock engages');
      // 자동으로 PIN 패드로 전환 + 안내
      assert(app.byId('patternPane').classList.contains('hidden') && !app.byId('pinPane').classList.contains('hidden'), 'PIN pad shown when pattern is locked');
      assert(app.byId('lockStatus').textContent.includes('마스터 비밀번호'), 'lock status tells to use master PIN');
      // 침입 로그: pfail 5건, 패턴 값 없음
      const intr = intrusionsOf(app);
      assertEq(intr.filter(e => e.r === 'pfail').length, 5, '5 pfail entries recorded');
      assert(!JSON.stringify(intr).includes('0-3-6-7'), 'intrusion log never stores the wrong pattern');

      // 잠금 중 패턴 패드로 전환하면 비활성화 + 안내 (올바른 패턴도 차단)
      app.clickEl(app.byId('lockModeToggle'));
      assert(!app.byId('patternPane').classList.contains('hidden'), 'toggle back to pattern pane while locked');
      assert(app.byId('patternPad').classList.contains('disabled'), 'pattern pad disabled while pattern-locked');
      assert(app.byId('lockStatus').textContent.includes('마스터 비밀번호'), 'pattern pane shows master-PIN notice');
      drawPattern(app, PAT);
      await sleep(300);
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'pattern blocked during pattern lock');
      assertEq(guardOf(app).fails, 5, 'blocked pattern attempt does not change fail count');

      // 쿨다운 만료 시뮬레이션 후에도 패턴은 잠금 → 마스터 비밀번호로만 해제 가능
      clearLockout(app);
      app.clickEl(app.byId('lockModeToggle')); // to PIN pane
      assert(!app.byId('pinPane').classList.contains('hidden'), 'PIN pane active for master PIN fallback');
      await clickLockPin(app, PIN);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'master PIN unlocks during pattern lock');
      g = guardOf(app);
      assertEq(g.fails, 0, 'master PIN unlock resets shared fails');
      assertEq(g.pfails, 0, 'master PIN unlock resets pfails');
      assertEq(g.patternLockUntil, 0, 'master PIN unlock lifts pattern lock');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'vault decrypted via master PIN fallback');

      // 잠금 후 다시 패턴 사용 가능
      app.lock();
      await longPressEquals(app);
      assert(!app.byId('patternPane').classList.contains('hidden'), 'pattern pad available again after master PIN reset');
      assert(!app.byId('patternPad').classList.contains('disabled'), 'pattern pad enabled again');
      drawPattern(app, PAT);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'pattern works again after reset');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'vault opened with pattern again');

      // 패턴 잠금 중 잘못된 PIN은 패턴 잠금을 해제하지 못함
      app.lock();
      await longPressEquals(app);
      for (let i = 1; i <= 5; i++) {
        if (guardOf(app).lockUntil > Date.now()) clearLockout(app);
        drawPattern(app, WRONG);
        if (i < 5) await waitFor(() => guardOf(app).pfails === i, 8000, 'relock pfails=' + i);
        else await waitFor(() => guardOf(app).patternLockUntil > Date.now(), 8000, 'relocked pattern');
      }
      clearLockout(app);
      // PIN 패드로 자동 전환됨
      await clickLockPin(app, '111111');
      await waitFor(() => guardOf(app).fails === 6, 8000, 'wrong PIN fail=6');
      const g3 = guardOf(app);
      assert(g3.patternLockUntil > Date.now(), 'wrong PIN does NOT lift the pattern lock');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'wrong PIN does not unlock');
      assert(!app.byId('lockScreen').classList.contains('hidden'), 'lock screen stays open after wrong PIN');
      clearLockout(app);
      await clickLockPin(app, PIN);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'correct master PIN after wrong PIN');
      assertEq(guardOf(app).patternLockUntil, 0, 'master PIN success clears pattern lock after wrong PIN attempt');
      assertEq(app.errors.length, 0, 'no runtime errors in pattern lockout test');
    } finally { app.cleanup(); }
  });

  /* ---------- 11. decoy pattern isolation, pattern change/remove, trigger clear ---------- */
  await test('11. 미끼 금고 패턴 별도 등록·격리, 패턴 변경·삭제, 비밀 수식 해제', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      const REAL_TITLE = '진짜 금고 패턴 메모';
      await app.addNote(REAL_TITLE, 'REAL_PATTERN_SECRET_77a1');
      const PAT_R = [0, 1, 2, 5, 8];
      const PAT_R2 = [2, 1, 0, 3, 4];
      await registerPatternViaUI(app, PAT_R);
      assertEq(ptnOf(app).count, 1, 'real pattern count = 1');

      // 미끼 금고 생성(기존 미끼 PIN)
      app.switchTab('security');
      await waitFor(() => app.byId('decoyPin'), 3000, 'decoy form');
      const DECOY_PIN = '739251';
      app.setValue(app.byId('decoyPin'), DECOY_PIN);
      app.setValue(app.byId('decoyPin2'), DECOY_PIN);
      app.clickEl(app.byId('decoyCreateBtn'));
      await waitFor(() => headersOf(app).length === 4, 12000, 'decoy PIN header created (4 headers)');
      await waitFor(() => app.byId('decoyChangeBtn'), 5000, 'decoy configured');
      app.lock();

      // 미끼 PIN으로 열어 미끼 금고 안에서 별도 패턴 등록
      assertEq(await app.unlockWithPin(DECOY_PIN), true, 'decoy PIN opens decoy vault');
      await waitFor(() => app.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'decoy vault content');
      const PAT_D = [6, 3, 0, 1];
      await registerPatternViaUI(app, PAT_D);
      assertEq(headersOf(app).length, 5, 'decoy pattern header appended (5 headers)');
      assertEq(ptnOf(app).count, 2, 'pattern count = 2 (real + decoy)');
      assert(!app.byId('vaultMain').textContent.includes(REAL_TITLE), 'decoy vault still isolated from real note');

      // 잠금 → 패턴 패드에서 미끼 패턴 → 미끼 금고만 열림
      app.lock();
      await longPressEquals(app);
      assert(!app.byId('patternPane').classList.contains('hidden'), 'pattern pad shown (2 patterns registered)');
      drawPattern(app, PAT_D);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'decoy pattern opens decoy vault');
      await waitFor(() => app.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'decoy notes visible via decoy pattern');
      assert(!app.byId('vaultMain').textContent.includes(REAL_TITLE), 'decoy pattern NEVER reveals real vault');
      assertEq(guardOf(app).fails, 0, 'decoy pattern success resets guard');

      // 잠금 → 실제 패턴 → 실제 금고만 열림
      app.lock();
      await longPressEquals(app);
      drawPattern(app, PAT_R);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'real pattern opens real vault');
      assert(app.byId('vaultMain').textContent.includes(REAL_TITLE), 'real pattern opens real vault note');
      assert(!app.byId('vaultMain').textContent.includes('장보기 메모'), 'real vault does not show decoy notes');

      // 비밀 수식 해제
      app.switchTab('security');
      await waitFor(() => app.byId('triggerInput'), 3000, 'trigger form for clear');
      app.setValue(app.byId('triggerInput'), '7×8');
      app.clickEl(app.byId('triggerSetBtn'));
      await waitFor(() => trigOf(app) !== null, 4000, 'trigger set before clear');
      app.clickEl(app.byId('triggerClearBtn'));
      await sleep(100);
      assertEq(trigOf(app), null, 'trigger cleared');
      assertEq(app.window.localStorage.getItem('av_trig'), null, 'av_trig removed from localStorage');
      assertEq(app.byId('triggerMsg').textContent.includes('해제'), true, 'clear notice shown');

      // 패턴 변경: 교체(추가 아님) → 옛 패턴 거부, 새 패턴 성공
      app.clickEl(app.byId('patternChangeBtn'));
      await waitFor(() => app.byId('patternCancelBtn'), 3000, 'pattern change pad');
      drawPattern(app, PAT_R2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'change confirm stage');
      drawPattern(app, PAT_R2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternChangeBtn'), 12000, 'pattern changed');
      assertEq(headersOf(app).length, 5, 'pattern change replaces header (still 5 headers)');
      assertEq(ptnOf(app).count, 2, 'pattern change does not change pattern count');
      app.lock();
      await longPressEquals(app);
      drawPattern(app, PAT_R);
      await waitFor(() => guardOf(app).pfails === 1, 8000, 'old pattern rejected after change');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'old pattern no longer unlocks');
      drawPattern(app, PAT_R2);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'new pattern unlocks after change');
      assert(app.byId('vaultMain').textContent.includes(REAL_TITLE), 'new pattern opens real vault');

      // 패턴 삭제(실제 금고) → 미끼 패턴만 남음
      app.switchTab('security');
      await waitFor(() => app.byId('patternRemoveBtn'), 3000, 'pattern remove button');
      app.clickEl(app.byId('patternRemoveBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'remove confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => ptnOf(app) && ptnOf(app).count === 1, 8000, 'pattern count back to 1');
      assertEq(headersOf(app).length, 4, 'real pattern header removed (4 headers)');
      await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern setup pad shown again');

      // 삭제 후: 옛 실제 패턴은 실패, 미끼 패턴은 여전히 미끼 금고를 연다
      app.lock();
      await longPressEquals(app);
      assert(!app.byId('patternPane').classList.contains('hidden'), 'pattern pad still default (decoy pattern remains)');
      drawPattern(app, PAT_R2);
      await waitFor(() => guardOf(app).pfails === 1, 8000, 'removed pattern rejected');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'removed pattern does not unlock');
      drawPattern(app, PAT_D);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'decoy pattern still unlocks decoy vault');
      await waitFor(() => app.byId('vaultMain').textContent.includes('장보기 메모'), 4000, 'decoy vault after real pattern removal');
      assertEq(app.errors.length, 0, 'no runtime errors in decoy pattern test');
    } finally { app.cleanup(); }
  });

  /* ---------- 12. v1.0.0 vault + backup compatibility ---------- */
  await test('12. v1.0.0 금고·암호화 백업 호환: 레거시 헤더/암호문 그대로 열고 패턴 등록·백업 복원', async () => {
    // 실제 v1.0.0 릴리스 커밋(96038a9)의 index.html로 v1.0.0 금고 생성
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show 96038a9:www/index.html').toString();
    assert(legacyHtml.includes('<meta name="app-version" content="1.0.0">'), 'legacy fixture is the real v1.0.0 HTML');
    const LEGACY_TITLE = 'v1.0.0 레거시 메모';
    const LEGACY_BODY = 'LEGACY_V100_SECRET_5a6b';
    let oldDump;
    {
      const oldApp = bootApp({ html: legacyHtml });
      try {
        await oldApp.createVault(PIN);
        await oldApp.addNote(LEGACY_TITLE, LEGACY_BODY);
        oldDump = await oldApp.dumpStorage();
        assertEq(oldDump.idb.length, 2, 'v1.0.0 vault has settings + note records');
        assertEq(JSON.parse(oldDump.local.av_hdrs).list.length, 2, 'v1.0.0 vault has pin + recovery headers');
      } finally { oldApp.cleanup(); }
    }

    // v1.0.1 앱을 v1.0.0 저장소 그대로 부팅 (자동 마이그레이션 없이도 호환 복호화)
    const app = bootApp({ seedLocal: oldDump.local });
    try {
      await app.seedIdb(oldDump.idb);
      assert(!app.byId('setupPin'), 'existing v1.0.0 headers detected (no setup modal)');
      assertEq(ptnOf(app), null, 'v1.0.0 storage has no pattern entry');
      assertEq(await app.unlockWithPin(PIN), true, 'v1.0.1 opens untouched v1.0.0 vault with original PIN');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'v1.0.0 note decrypted by v1.0.1');
      assertEq(headersOf(app).length, 2, 'no header rewrite on v1.0.0 unlock (still 2)');

      // 레거시 금고에 패턴 등록 → settings에 patternSalt/pinSalt가 암호화 저장됨
      const PAT = [1, 4, 7, 8, 5];
      await registerPatternViaUI(app, PAT);
      assertEq(headersOf(app).length, 3, 'pattern header added to legacy vault (3 headers)');
      assertEq(ptnOf(app).count, 1, 'pattern count = 1 on legacy vault');
      const dumpAfter = await app.dumpStorage();
      assertEq(dumpAfter.idb.length, 2, 'settings item updated in place (still 2 records)');

      // 암호화 백업 내보내기: 헤더 3개 + patternCount 1, 평문·패턴 부재
      app.switchTab('security');
      await waitFor(() => app.byId('exportBackupBtn'), 3000, 'export button');
      const dlBefore = app.getDownloads().length;
      app.clickEl(app.byId('exportBackupBtn'));
      await waitFor(() => app.getDownloads().length > dlBefore, 5000, 'backup download');
      const dl = app.getDownloads()[app.getDownloads().length - 1];
      const backupText = await app.readBlob(app.getBlobForUrl(dl.href));
      const bundle = JSON.parse(backupText);
      assertEq(bundle.format, 'aegisvault', 'backup format v1');
      assertEq(bundle.headers.length, 3, 'backup carries 3 opaque headers (pin/recovery/pattern)');
      assertEq(bundle.patternCount, 1, 'backup carries patternCount metadata');
      assertEq(Object.keys(bundle.headers[0]).sort().join(','), 'ct,it,iv,kdf,salt', 'backup header stays opaque 5 fields');
      for (const secret of [LEGACY_BODY, LEGACY_TITLE, '1-4-7-8-5', PIN]) {
        assert(!backupText.includes(secret), 'backup contains NO plaintext: ' + secret);
      }

      // 초기화 → 백업 가져오기 → 패턴 잠금 해제까지 복원
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reset confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.byId('setupPin'), 8000, 'setup modal after reset');
      assertEq(app.window.localStorage.getItem('av_ptn'), null, 'wipe cleared pattern count');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'wipe cleared headers');
      app.clickEl(app.byId('setupRestore'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'restore picker');
      app.setPickerFile(app.makeFile('legacy-v101.aegisvault', 'application/json', backupText));
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') && JSON.parse(app.window.localStorage.getItem('av_hdrs')).list.length === 3, 8000, 'headers restored');
      await waitFor(() => !app.byId('setupPin'), 5000, 'setup modal closed after import');
      assertEq(ptnOf(app).count, 1, 'pattern count restored from backup metadata');
      await waitFor(async () => (await app.dumpStorage()).idb.length === 2, 8000, 'items restored');

      // 복원 후 = 길게 누르기 → 패턴 패드 → 패턴으로 레거시 금고 열림
      await longPressEquals(app);
      assert(!app.byId('patternPane').classList.contains('hidden'), 'restored pattern available on lock screen');
      drawPattern(app, PAT);
      await waitFor(() => !app.byId('vaultScreen').classList.contains('hidden'), 15000, 'restored vault opens with pattern');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'restored legacy note decrypted via pattern');
      assertEq(guardOf(app).fails, 0, 'guard clean after restored pattern unlock');
      assertEq(app.errors.length, 0, 'no runtime errors in v1.0.0 compatibility test');
    } finally { app.cleanup(); }
  });

  /* ---------- 13. pattern failures linked to auto-wipe + static v1.0.1 security checks ---------- */
  await test('13. 패턴 실패 자폭 카운트 연동(패턴5+PIN5=10회 소거) 및 v1.0.1 정적 보안 검사', async () => {
    const app = bootApp();
    try {
      await app.createVault(PIN);
      await app.addNote('자폭 패턴 메모', 'WIPE_PATTERN_SECRET_123');
      const PAT = [0, 4, 8, 7];
      const WRONG = [0, 3, 6, 7];
      await registerPatternViaUI(app, PAT);
      // 자폭 옵션 ON
      app.switchTab('security');
      await waitFor(() => app.byId('wipeToggle'), 3000, 'wipe toggle');
      app.byId('wipeToggle').checked = true;
      app.byId('wipeToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await waitFor(() => {
        const o = JSON.parse(app.window.localStorage.getItem('av_opt') || '{}');
        return o.wipeReal === true;
      }, 5000, 'wipe option persisted');
      app.lock();
      await longPressEquals(app);

      // 패턴 5회 실패 (공유 fails 1..5, 5회째 패턴 잠금 + PIN 패드 자동 전환)
      for (let i = 1; i <= 5; i++) {
        if (guardOf(app).lockUntil > Date.now()) clearLockout(app);
        drawPattern(app, WRONG);
        if (i < 5) await waitFor(() => guardOf(app).pfails === i, 8000, 'wipe pfails=' + i);
        else await waitFor(() => guardOf(app).patternLockUntil > Date.now(), 8000, 'wipe pattern lock');
      }
      assertEq(guardOf(app).fails, 5, 'pattern failures counted in shared wipe counter (5)');
      assert(!app.byId('pinPane').classList.contains('hidden'), 'PIN pad auto-shown after 5 pattern failures');

      // 마스터 PIN 5회 추가 실패 → 공유 fails 10 → 자동 소거
      for (let i = 6; i <= 9; i++) {
        if (guardOf(app).lockUntil > Date.now()) clearLockout(app);
        await clickLockPin(app, '444444');
        await waitFor(() => guardOf(app).fails === i, 8000, 'wipe fails=' + i);
        assert(headersOf(app).length === 3, 'data kept before 10th failure (fails=' + i + ')');
      }
      clearLockout(app);
      await clickLockPin(app, '444444');
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') === null, 12000, 'headers wiped at 10th shared failure');
      assertEq(app.window.localStorage.getItem('av_guard'), null, 'guard wiped');
      assertEq(app.window.localStorage.getItem('av_intr'), null, 'intrusion log wiped');
      assertEq(app.window.localStorage.getItem('av_opt'), null, 'opt wiped');
      assertEq(app.window.localStorage.getItem('av_ptn'), null, 'pattern count wiped');
      const dump = await app.dumpStorage();
      assertEq(dump.idb.length, 0, 'all encrypted IDB records wiped');
      assertEq(Object.keys(dump.local).length, 0, 'localStorage empty after pattern+PIN auto-wipe');
      assert(app.byId('lockScreen').classList.contains('hidden'), 'lock screen closed after auto-wipe');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'stays on calculator after auto-wipe');
      assert(app.isVisible('calcScreen'), 'calculator visible after auto-wipe');

      // 정적 보안·버전 검사
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      assert(html.includes('<meta name="app-version" content="1.0.1">'), 'index.html app-version = 1.0.1');
      assert(html.includes("var APP_VERSION = '1.0.1'"), 'APP_VERSION = 1.0.1');
      const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'package.json'), 'utf8'));
      assertEq(pkg.version, '1.0.1', 'package.json version = 1.0.1');
      assert(html.includes('PATTERN_MIN_DOTS = 4'), 'pattern minimum 4 dots constant');
      assert(html.includes('PATTERN_MAX_FAILS = 5'), 'pattern 5-fail lock constant');
      assert(html.includes("type: 'pattern'"), 'pattern KEK header built via buildHeader (type pattern)');
      assert(html.includes("tryUnlockSecret(patternStr, 'pattern')"), 'pattern unlock only matches pattern-type headers');
      assert(!/localStorage\.setItem\([^)]*patternStr/.test(html), 'pattern string is never passed to localStorage.setItem');
      assert(!/localStorage\.setItem\([^)]*state\.lockPin/.test(html), 'lock PIN is never passed to localStorage.setItem');
      assert(!/recordIntrusion\([^)]*patternStr/.test(html), 'intrusion log never receives the pattern string');
      assert(html.includes('id="patternPad"') && html.includes("id: 'patternSetupPad'"), 'pattern pad canvases present');
      assert(html.includes('id="hideLineToggle"') && html.includes('id="lockModeToggle"') && html.includes('id="pinKeypad"'), 'lock screen controls present');
      assert(html.includes('비밀번호로 풀기') && html.includes('패턴 숨기기') && html.includes('선 안 보이기'), 'required toggle labels present');
      assert(html.includes('patternLockUntil') && html.includes('pfails'), 'pattern lockout integrated into shared guard');
      assert(html.includes("LS_PTN = 'av_ptn'") && html.includes("LS_TRIG = 'av_trig'"), 'non-secret pattern count / trigger key constants present');
      assert(html.includes('aegis-trigger-v1|'), 'secret trigger compared via salted SHA-256 hash');
      assertEq(app.errors.length, 0, 'no runtime errors in wipe/static test');
    } finally { app.cleanup(); }
  });

  /* ---------- 결과 저장 ---------- */
  const summary = '\n========================================\nTOTAL: ' + pass + ' passed, ' + fail + ' failed\n' + resultsLog.join('\n') + '\n';
  console.log(summary);
  if (fail > 0) {
    console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
  }
  fs.writeFileSync(RESULTS_PATH, 'AEGIS VAULT test results @ ' + new Date().toISOString() + '\n' + summary + (fail ? '\nFAILURES:\n' + failures.map(f => ' - ' + f).join('\n') + '\n' : ''));
  process.exit(fail === 0 ? 0 : 1);
}

main().catch(e => { console.error('SUITE CRASH', e); process.exit(2); });
