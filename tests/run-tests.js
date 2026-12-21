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
    assert(gradle.includes('versionName "1.0.0"'), 'versionName 1.0.0');
    assert(gradle.includes('versionCode 1'), 'versionCode 1');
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
    const apkPath = path.join(PROJECT, 'apk/프라이빗-숨김-금고-테스트-v1.0.0.apk');
    assert(fs.existsSync(apkPath), 'APK exists at project apk/ path: ' + apkPath);
    const dlApk = '/workspace/downloads/프라이빗-숨김-금고-테스트-v1.0.0.apk';
    assert(fs.existsSync(dlApk), 'APK exists at downloads path');
    const sha = (p) => cp.execSync('sha256sum "' + p + '"').toString().split(' ')[0];
    assertEq(sha(apkPath), sha(dlApk), 'project APK and downloads APK are byte-identical');
    const bt = path.join('/workspace/.toolchain/android-sdk/build-tools/34.0.0');
    const envJ = Object.assign({}, process.env, { JAVA_HOME: '/workspace/.toolchain/jdk', PATH: '/workspace/.toolchain/jdk/bin:' + process.env.PATH });
    const verify = cp.execSync(path.join(bt, 'apksigner') + ' verify --verbose --print-certs "' + apkPath + '" 2>&1', { env: envJ }).toString();
    assert(verify.includes('Verifies'), 'apksigner verify: Verifies');
    assert(/Verified using v1 scheme \(JAR signing\): true|Verified using v2 scheme/.test(verify), 'apksigner reports v1/v2 scheme verified');
    const badging = cp.execSync(path.join(bt, 'aapt') + ' dump badging "' + apkPath + '" 2>&1', { env: envJ }).toString();
    assert(badging.includes("package: name='com.aegisvault.app' versionCode='1' versionName='1.0.0'"), 'aapt badging package/version correct');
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
