'use strict';
/**
 * LockOn (락온) v1.0.6 — 대용량 영상 스트리밍 암호화 · 금고 내 재생 · 무료 100MB 한도 전수 자동 검증
 * 실행: node run-tests.js
 * 실제 DOM(jsdom) + 실제 WebCrypto(PBKDF2 600,000회/AES-GCM) + IndexedDB(fake-indexeddb) +
 * Android Keystore 브리지 목업(window.LockOnNative)에서 배포용 www/index.html 을 그대로 구동해 검증한다.
 */
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const nodeCrypto = require('node:crypto');
const { webcrypto } = require('node:crypto');
const { bootApp, makeNativeBridge, waitFor, sleep, HTML_PATH } = require('./harness');
const subtle = webcrypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

const TEST_DIR = '/workspace/tmp/aegisvault';
const RESULTS_PATH = path.join(TEST_DIR, 'test-results.txt');
const PROJECT = '/workspace/projects/stealth-vault-app';
const PEPPER = 'TEST_PEPPER_32BYTES_0123456789';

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
function b64buf(s) { return Buffer.from(s, 'base64'); }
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
function localStorageKeyNames(dump) { return Object.keys(dump.local || {}).join(','); }

function hmacBinding(secret, pepper) {
  return nodeCrypto.createHmac('sha256', Buffer.from(pepper || PEPPER, 'utf8')).update(String(secret), 'utf8').digest('base64');
}

/** Independent crypto verification using Node WebCrypto directly against raw storage. */
async function cryptoMapForSecret(app, secret, opts = {}) {
  const dump = await app.dumpStorage();
  if (!dump.local.av_hdrs) return null;
  const headers = JSON.parse(dump.local.av_hdrs).list;
  let meta = null, slot = -1;
  for (let hi = 0; hi < headers.length; hi++) {
    const h = headers[hi];
    let effective = secret;
    if (h.binding === 'keystore-hmac-sha256-v1') {
      if (!opts.pepper) continue; // 기기 바인딩 헤더는 pepper 없이 복호화 불가
      effective = hmacBinding(secret, opts.pepper);
    }
    try {
      const baseKey = await subtle.importKey('raw', enc.encode(effective), 'PBKDF2', false, ['deriveKey']);
      const kek = await subtle.deriveKey({ name: 'PBKDF2', salt: new Uint8Array(b64buf(h.salt)), iterations: h.it, hash: 'SHA-256' }, baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const pt = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b64buf(h.iv)) }, kek, new Uint8Array(b64buf(h.ct)));
      meta = JSON.parse(dec.decode(pt)); meta.__hdrSlot = hi; slot = hi; break;
    } catch (e) { /* try next header */ }
  }
  if (!meta) return null;
  const dek = await subtle.importKey('raw', new Uint8Array(b64buf(meta.dek)), { name: 'AES-GCM' }, false, ['decrypt']);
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

/* ---------- shared 6-dot pattern fixtures (v1.0.4 최소 6점) ---------- */
const PAT = [0, 1, 2, 5, 8, 7];
const PAT_STR = '0-1-2-5-8-7';
const PAT2 = [2, 1, 0, 3, 6, 7];
const PAT2_STR = '2-1-0-3-6-7';
const PAT3 = [4, 0, 3, 6, 7, 8];
const PAT3_STR = '4-0-3-6-7-8';
const PAT_L = [1, 4, 7, 8, 5, 2];
const PAT_L_STR = '1-4-7-8-5-2';
const WRONG = [6, 3, 0, 1, 2, 5];
const WRONG_STR = '6-3-0-1-2-5';
const WRONG2 = [7, 8, 5, 2, 1, 0];
const SHORT5 = [0, 1, 2, 5, 8];
const SHORT3 = [0, 1, 2];
const PIN = '482913';

async function registerPatternViaUI(app, dots) {
  app.switchTab('security');
  await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern setup pad');
  app.drawPattern(dots, { canvas: app.byId('patternSetupPad') });
  await waitFor(() => app.byId('patternSetupMsg') && /한 번 더|once more/.test(app.byId('patternSetupMsg').textContent), 3000, 'pattern confirm stage');
  app.drawPattern(dots, { canvas: app.byId('patternSetupPad') });
  await waitFor(() => app.byId('patternChangeBtn'), 20000, 'pattern registered');
}
function pngSize(buf) {
  if (buf.slice(0, 8).toString('hex') !== '89504e470d0a1a0a') throw new Error('not a PNG');
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20), bitDepth: buf[24], colorType: buf[25] };
}
function setHidden(app, hidden) {
  Object.defineProperty(app.document, 'hidden', { configurable: true, get: () => hidden });
  app.document.dispatchEvent(new app.window.Event('visibilitychange'));
}
async function legacyVaultCtx(app) {
  // 레거시 fixture(v1.0.0~v1.0.3) 부팅 후 패턴 설정 → 금고 화면까지
  const code = await app.setupVault(PAT);
  await waitFor(() => app.isVisible('vaultScreen'), 3000, 'legacy vault visible').catch(() => {});
  return code;
}

/* ============================================================ */
async function main() {

  /* ---------- 1. 최초 실행: 최소 6점·복구 코드 없음 고지·단일 헤더 ---------- */
  await test('1. 최초 실행: 5점 거부·6점 2회 확인·복구 코드 없음 고지 → 금고 생성 → 금고 문 열림 (단일 600,000회·기기 바인딩 헤더)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen visible on first run');
      assert(!app.isVisible('lockScreen'), 'lock screen hidden on first run');
      assert(!app.isVisible('vaultScreen'), 'vault hidden on first run');
      assertEq(app.byId('revealScreen'), null, 'recovery reveal screen removed');
      assertEq(app.byId('forgotBtn'), null, 'forgot-pattern recovery button removed');
      assertEq(app.byId('calcScreen'), null, 'calculator disguise screen removed');
      assertEq(app.byId('setupNoRecoveryNotice').textContent, '복구 코드가 없어 패턴을 잊으면 개발자도 복구할 수 없으며, 초기화만 가능합니다.', 'no-recovery warning text exact on setup screen');
      assertEq(app.byId('setupMsg').textContent, '보안을 위해 최소 6개의 점을 연결해 주세요.', 'setup initial hint = min 6 dots');
      assert(/^\d{2}:\d{2}$/.test(app.byId('setupClock').textContent), 'setup screen shows phone-style clock HH:MM');
      assert(app.byId('setupDate').textContent.length > 0, 'setup screen shows date line');
      assert(app.document.querySelector('#setupScreen .lock-icon svg') !== null, 'lock icon shown');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'stage 1 title exact');

      // 5점 패턴은 최소 6점 규칙으로 거부
      app.drawPattern(SHORT5, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupMsg').textContent.includes('최소 6개'), 3000, 'min 6 dots rejected');
      assert(app.byId('setupMsg').textContent.includes('보안을 위해'), 'min-6 rejection wording shown');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'still stage 1 after 5-dot pattern');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'no headers created by rejected short pattern');

      // 3점도 동일 거부
      app.drawPattern(SHORT3, { canvas: app.byId('setupPad') });
      await sleep(100);
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'no headers after 3-dot pattern');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'still stage 1 after 3-dot');

      // 6점 1단계 통과 → 2단계 확인 → 불일치 → 처음부터
      app.drawPattern(PAT, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupTitle').textContent === '확인을 위해 한 번 더 그려 주세요', 3000, 'stage 2 confirm title');
      app.drawPattern(PAT2, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupTitle').textContent === '잠금 해제 패턴을 그려 주세요', 3000, 'mismatch resets to stage 1');
      assert(app.byId('setupMsg').textContent.includes('일치하지 않습니다'), 'mismatch notice shown');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'mismatch creates no headers');

      // 정상 6점 2회 일치 → 금고 생성 (복구 코드 화면 없이 바로 금고 + 문 열림 영상)
      const ret = await app.setupVault(PAT);
      assertEq(ret, null, 'v1.0.4 setup returns no recovery code');
      assert(app.isVisible('vaultScreen'), 'vault visible right after setup');
      assert(app.isVisible('doorOverlay'), 'vault door open video starts right after setup');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      assertEq(app.byId('vaultStatusLabel').textContent, '암호화 활성', 'vault status label');
      assertEq(app.document.querySelector('.vault-tab.active').getAttribute('data-tab'), 'notes', 'vault opens on notes tab');

      // 헤더: 패턴 1개만, 600,000회, 기기 바인딩, opaque 필드
      const headers = headersOf(app);
      assertEq(headers.length, 1, 'v1.0.4 vault has exactly 1 header (pattern only, no recovery header)');
      const h = headers[0];
      assertEq(h.kdf, 'PBKDF2-SHA256', 'header kdf');
      assertEq(h.it, 600000, 'header iterations = 600,000');
      assertEq(h.binding, 'keystore-hmac-sha256-v1', 'header binding = keystore-hmac-sha256-v1');
      assertEq(b64buf(h.salt).length, 16, 'header salt = 16 bytes');
      assertEq(b64buf(h.iv).length, 12, 'header iv = 12 bytes');
      assertEq(Object.keys(h).sort().join(','), 'binding,ct,it,iv,kdf,salt', 'header fields opaque (no pattern/secret)');
      assertEq(ptnOf(app).count, 1, 'pattern count = 1');

      // 독립 암호학 검증: HMAC(pepper, pattern) → PBKDF2 600,000 → AES-GCM 복호화
      assert(nb.calls.derive.includes(PAT_STR), 'native bridge deriveBinding received the pattern string');
      assertEq(await cryptoMapForSecret(app, PAT_STR), null, 'bound header CANNOT be decrypted without the device pepper');
      const map = await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER });
      assert(!!map, 'bound header decrypts with HMAC(pepper, pattern) + PBKDF2 600,000');
      assertEq(map.meta.type, 'pattern', 'header payload type = pattern');
      assertEq(map.meta.kindId, 'real', 'header payload kindId = real');
      assertEq(b64buf(map.meta.dek).length, 32, 'wrapped DEK is 32 bytes');
      const settingsRec = map.decrypted.find(o => o.kind === 'settings');
      assert(!!settingsRec, 'settings record decrypted');
      assert(!('recoverySalt' in settingsRec), 'settings has no recoverySalt field');
      assertEq(settingsRec.patternSalt, h.salt, 'settings.patternSalt matches the pattern header salt');
      assertEq(app.errors.length, 0, 'no runtime errors in first-run setup test');

      // 계정 잠금 해제 화면에도 복구 코드 대체 UI 없음
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen');
      assertEq(app.byId('forgotBtn'), null, 'lock screen has no recovery button');
      assertEq(app.byId('lockTitle').textContent, '패턴으로 잠금 해제', 'lock title');
      assert(app.byId('lockStatus').textContent.includes('최소 6점'), 'lock hint mentions minimum 6 dots');
    } finally { app.cleanup(); }
  });

  /* ---------- 2. 600,000회 + 기기 바인딩 + AES-256-GCM 저장소 평문 0바이트 ---------- */
  await test('2. PBKDF2(600,000)+Keystore 기기 바인딩+AES-256-GCM 암호화 및 저장소 평문 0바이트 증명(패턴·메모·사진·파일)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      const NOTE_TITLE = '프로젝트 계약서 메모';
      const NOTE_BODY = 'CONFIDENTIAL_MEMO_BODY_7f3a9c — 급여 협상 조건과 타임라인';
      await app.addNote(NOTE_TITLE, NOTE_BODY);
      const photoName = 'secret-holiday-photo.png';
      await app.addPhoto(app.makeFile(photoName, 'image/png', makeTinyPng()));
      const fileName = 'top-secret-salary.txt';
      const fileContent = 'CONFIDENTIAL_SALARY_987654321\n<secret>payroll</secret>';
      await app.addFile(app.makeFile(fileName, 'text/plain', fileContent));

      const headers = headersOf(app);
      assertEq(headers.length, 1, 'headers = single pattern header');
      assertEq(headers[0].it, 600000, 'iterations 600,000');
      assertEq(headers[0].binding, 'keystore-hmac-sha256-v1', 'binding recorded');
      for (const h of headers) {
        assertEq(Object.keys(h).sort().join(','), 'binding,ct,it,iv,kdf,salt', 'header fields opaque');
        assert(b64buf(h.ct).length >= 16 + 32, 'header ct contains GCM tag + wrapped DEK');
      }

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
      assertEq(dump.local.av_ptn, JSON.stringify({ count: 1 }), 'av_ptn stores count only');
      assertEq(localStorageKeyNames(dump).split(',').sort().join(','), 'av_guard,av_hdrs,av_lang,av_ptn,av_trial', 'localStorage holds only opaque headers, pattern count, zeroed guard, non-secret trial start (av_trial), and UI language (av_lang)');
      const trialMeta = JSON.parse(dump.local.av_trial || 'null');
      assert(!!trialMeta && typeof trialMeta.startAt === 'number' && !('pattern' in trialMeta), 'av_trial stores only trial start timestamp (no secret material)');
      assert(dump.local.av_lang === 'ko', 'av_lang stores only UI language code (ko/en), no secret material');

      // 평문·패턴 0건 검증
      const hay = app.storageSearchText(dump);
      const secrets = [
        PAT_STR, '012587', Buffer.from(PAT_STR, 'utf8').toString('base64'), Buffer.from('012587', 'utf8').toString('base64'),
        NOTE_TITLE, NOTE_BODY, 'CONFIDENTIAL_MEMO_BODY_7f3a9c', photoName, fileName, 'CONFIDENTIAL_SALARY_987654321', 'payroll', '급여 협상'
      ];
      for (const s of secrets) assert(!hay.includes(s), 'raw storage does NOT contain plaintext: ' + s);
      const localStr = JSON.stringify(dump.local);
      assert(!localStr.includes('"title"') && !localStr.includes('"body"'), 'localStorage has no note fields');

      // 잠금 → 잠금 화면 → DEK 초기화 → 패턴 재입력 → 복호화
      await app.lock();
      assert(app.isVisible('lockScreen'), 'locked: lock screen shown');
      assert(!app.isVisible('vaultScreen'), 'locked: vault hidden');
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'locked: decrypted vault DOM wiped');
      const pLocked = app.probe();
      assert(pLocked.dekNull && pLocked.dekRawNull && pLocked.settingsNull && pLocked.metaNull && pLocked.itemCount === 0, 'locked: DEK/cache/state cleared');
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock with correct 6-dot pattern');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      assert(app.byId('vaultMain').textContent.includes(NOTE_TITLE), 'note title decrypted after unlock');
      app.switchTab('photos');
      await waitFor(() => app.document.querySelectorAll('.photo-thumb').length === 1, 3000, 'photo grid');
      assertEq(app.document.querySelector('.photo-thumb img').getAttribute('alt'), photoName, 'photo name decrypted');
      app.switchTab('files');
      await waitFor(() => app.document.querySelectorAll('.item-card').length === 1, 3000, 'file list');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('fileTextPreview'), 3000, 'file detail preview');
      assertEq(app.byId('fileTextPreview').textContent, fileContent, 'file text preview decrypted exactly');

      // v1.0.4: 다운로드는 Android WebView 에서 네이티브 SAF 저장 브리지로 전달된다
      assertEq(nb.calls.save.length, 0, 'no native save yet');
      app.clickEl(app.byId('detailDownloadBtn'));
      await waitFor(() => nb.calls.save.length === 1, 4000, 'native saveDocument called on download');
      const saved = nb.calls.save[0];
      assertEq(saved.filename, 'top-secret-salary.txt', 'save filename preserves original name');
      assertEq(saved.mime, 'text/plain', 'save mime = text/plain');
      assertEq(Buffer.from(saved.base64Data, 'base64').toString('utf8'), fileContent, 'save payload = decrypted file bytes');
      assert(app.toastText().includes('저장할 위치'), 'toast asks user to choose save location');
      app.window.__aegisSaveFileResult('ok');
      assert(app.toastText().includes('저장했습니다'), 'save result toast shown');
      app.clickEl(app.byId('detailCloseBtn'));

      // AES-GCM 무결성: 암호문 1바이트 변조 시 해당 아이템만 인증 실패로 제외
      await app.lock();
      const recs = (await app.dumpStorage()).idb;
      const cmap = await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER });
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
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 3');
      let visible = 0;
      for (const tab of ['notes', 'photos', 'files']) {
        app.switchTab(tab);
        visible += app.document.querySelectorAll('.item-card, .photo-thumb').length;
      }
      assertEq(visible, 2, 'tampered (1-byte flipped) item rejected by AES-GCM auth, other 2 intact');
      assertEq(app.errors.length, 0, 'no runtime errors in crypto test');
    } finally { app.cleanup(); }
  });

  /* ---------- 3. 오패턴·지수 쿨다운 5/7/9회·침입 로그·성공 시 초기화 ---------- */
  await test('3. 오패턴 거부(6점 미만 거부 포함)·지수 쿨다운(5회 30초·7회 5분·9회 30분)·침입 로그(점 개수만)·성공 시 카운터 초기화', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      await app.addNote('패턴 잠금 테스트 메모', 'PATTERN_LOCK_SECRET_91d2');
      await app.lock();

      // 6점 미만 입력: 거부 + 실패 카운트/로그/스피너 없음
      app.drawPattern(SHORT5, { canvas: app.byId('patternPad') });
      await sleep(150);
      assert(app.byId('lockStatus').textContent.includes('최소 6개'), 'lock screen rejects <6 dots with min-6 notice');
      assertEq(guardOf(app).fails || 0, 0, 'short pattern does not increment fail counter');
      assertEq(intrusionsOf(app).length, 0, 'short pattern not logged as intrusion');
      assert(!app.isVisible('busyOverlay'), 'short pattern does not trigger KDF spinner');

      // 1~9회 오패턴: 5/7/9회 지수 쿨다운
      const cdExpect = { 5: 30, 6: 30, 7: 300, 8: 300, 9: 1800 };
      for (let i = 1; i <= 9; i++) {
        if (guardOf(app).lockUntil > Date.now()) {
          clearCooldownOnly(app);
          await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 4000, 'pad enabled before ' + i);
        }
        app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
        await waitFor(() => guardOf(app).fails === i, 12000, 'fails=' + i);
        const gg = guardOf(app);
        if (i >= 5) {
          const ms = gg.lockUntil - Date.now();
          const want = cdExpect[i] * 1000;
          assert(ms > want - 8000 && ms <= want, i + 'th failure cooldown = ' + cdExpect[i] + 's (got ' + ms + 'ms)');
        } else {
          assert(!gg.lockUntil || gg.lockUntil < Date.now(), 'no cooldown before 5th failure (' + i + ')');
        }
      }
      let g = guardOf(app);
      assertEq(g.fails, 9, '9 consecutive fails counted');
      assert(!('pfails' in g) && !('patternLockUntil' in g), 'old permanent pattern-lock fields removed from guard');
      assert(app.byId('patternPad').classList.contains('disabled'), 'pattern pad disabled during 30-min cooldown');
      assert(app.byId('lockStatus').textContent.includes('30분'), 'lock status shows 30-minute cooldown countdown');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'vault stays hidden after 9 wrong patterns');

      // 침입 로그: 9건(short 제외), 점 개수만, 패턴 값 없음
      const intr = intrusionsOf(app);
      assertEq(intr.length, 9, '9 fail entries recorded');
      for (const e of intr) {
        assertEq(Object.keys(e).sort().join(','), 'len,r,t', 'log entry contains ONLY t/len/r');
        assertEq(e.len, 6, 'pattern log stores dot count only (6)');
        assertEq(e.r, 'fail', 'log entry kind = fail');
      }
      assert(!JSON.stringify(intr).includes(WRONG_STR) && !JSON.stringify(intr).includes('630125'), 'intrusion log never stores the wrong pattern');

      // 쿨다운 중 입력 차단(카운트 변동 없음)
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await sleep(250);
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'pattern blocked during cooldown');
      assertEq(guardOf(app).fails, 9, 'blocked attempt during cooldown does not change fail count');

      // 쿨다운 해제 → 올바른 패턴 → 열림 + 카운터 초기화
      clearCooldownOnly(app);
      await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 4000, 'pad enabled after cooldown clear');
      assertEq(await app.unlockWithPattern(PAT), true, 'correct pattern opens vault after cooldown');
      g = guardOf(app);
      assertEq(g.fails, 0, 'successful unlock resets fail count');
      assertEq(g.lockUntil, 0, 'successful unlock clears lockUntil');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      assert(app.byId('vaultMain').textContent.includes('패턴 잠금 테스트 메모'), 'vault data intact and decrypted');
      assertEq(app.errors.length, 0, 'no runtime errors in wrong-pattern test');
    } finally { app.cleanup(); }
  });

  /* ---------- 3b. 10회째 자동 소거 ON ---------- */
  await test('3b. 연속 10회 실패(자동 소거 옵션 ON) → 헤더·암호문·로그 완전 삭제 후 최초 설정 화면', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      await app.addNote('소거 대상 메모', 'WIPE_ME_12345');
      app.switchTab('security');
      await waitFor(() => app.byId('wipeToggle'), 3000, 'wipe toggle');
      app.byId('wipeToggle').checked = true;
      app.byId('wipeToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await waitFor(() => optOf(app) && optOf(app).wipeReal === true, 5000, 'wipe option persisted while locked');
      assertEq(Object.keys(optOf(app)).sort().join(','), 'wipeReal', 'opt holds wipeReal only');
      await app.lock();
      // 9회까지 실패한 상태를 시드(앞선 9회 연속 실패와 동일한 저장 상태)
      app.window.localStorage.setItem('av_guard', JSON.stringify({ fails: 9, lockUntil: 0, lastFail: Date.now() - 500 }));
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') === null, 12000, 'headers wiped after 10th failure');
      assertEq(app.window.localStorage.getItem('av_guard'), null, 'guard wiped');
      assertEq(app.window.localStorage.getItem('av_intr'), null, 'intrusion log wiped');
      assertEq(app.window.localStorage.getItem('av_opt'), null, 'opt wiped');
      assertEq(app.window.localStorage.getItem('av_ptn'), null, 'pattern count wiped');
      const dump = await app.dumpStorage();
      assertEq(dump.idb.length, 0, 'all encrypted IDB records wiped');
      assertEq(Object.keys(dump.local).sort().join(','), 'av_lang', 'localStorage keeps only UI language (av_lang, non-secret) after auto-wipe');
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen after auto-wipe');
      assert(!app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'lock/vault screens hidden after auto-wipe');
      assert(app.toastText().includes('삭제'), 'wipe toast shown');
      assertEq(app.errors.length, 0, 'no runtime errors in auto-wipe test');
    } finally { app.cleanup(); }
  });

  /* ---------- 3c. 10회째 자동 소거 OFF → 데이터 유지 + 30분 잠금 ---------- */
  await test('3c. 연속 10회 실패(자동 소거 옵션 OFF) → 금고 데이터 유지 + 30분 잠금 (복구 코드 요구 없음)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      await app.addNote('유지 메모', 'KEEP_ME_67890');
      await app.lock();
      app.window.localStorage.setItem('av_guard', JSON.stringify({ fails: 9, lockUntil: 0, lastFail: Date.now() - 500 }));
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      await waitFor(() => guardOf(app).fails === 10, 12000, 'fails=10');
      const gg = guardOf(app);
      const ms = gg.lockUntil - Date.now();
      assert(ms > 1800000 - 8000 && ms <= 1800000, '10th failure -> 30-minute cooldown (got ' + ms + 'ms)');
      assertEq(headersOf(app).length, 1, 'auto-wipe OFF keeps the single header');
      assert((await app.dumpStorage()).idb.length > 0, 'auto-wipe OFF keeps encrypted items');
      assert(app.byId('patternPad').classList.contains('disabled'), 'pad disabled during 30-min lock');
      assert(!app.byId('lockStatus').textContent.includes('복구 코드'), 'no recovery-code prompt on lock screen');
      // 해제 후 정상 열림
      clearCooldownOnly(app);
      await waitFor(() => !app.byId('patternPad').classList.contains('disabled'), 4000, 'pad enabled');
      assertEq(await app.unlockWithPattern(PAT), true, 'vault opens with correct pattern after 10th failure lockout');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      assert(app.byId('vaultMain').textContent.includes('유지 메모'), 'data intact after 10th failure with wipe OFF');
      assertEq(app.errors.length, 0, 'no runtime errors in wipe-OFF test');
    } finally { app.cleanup(); }
  });

  /* ---------- 4. 복구 코드 완전 제거 정적/런타임 검사 ---------- */
  await test('4. 복구 코드 완전 제거: UI·함수·헤더 생성·저장 키·문구 잔재 0건, 복구 코드 없음 고지·최소 6점 문구 존재', async () => {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    const removedTokens = [
      'revealScreen', 'recoveryRevealCode', 'recoveryCopyBtn', 'recoveryAck', 'recoveryStartBtn',
      'forgotBtn', 'recoveryReissueBtn', 'recoveryReissueCode', 'recoveryReissueMsg', 'recoveryReissueAck',
      'recoveryInput', 'recoverySubmitBtn', 'recoveryError', 'recoveryCancelBtn',
      'generateRecoveryCode', 'normalizeRecovery', 'reissueRecoveryCode', 'openRecoveryModal', 'showRecoveryReissueModal', 'showRecoveryReveal',
      'RECOVERY_ALPHABET', "type: 'recovery'", 'RECOVERY CODE', '복구 코드 재발급', '패턴을 잊으셨나요?',
      'patternLockUntil', 'PATTERN_MAX_FAILS', 'PATTERN_LOCK_MS', 'pfails',
      'copyText(', 'fallbackCopy(', 'selectTextElement('
    ];
    for (const tok of removedTokens) assert(!html.includes(tok), 'removed recovery/lockout token absent: ' + tok);
    assert(html.includes("var LS_HEADERS = 'av_hdrs'") && html.includes("var LS_GUARD = 'av_guard'") && html.includes("var LS_INTR = 'av_intr'"), 'storage keys kept');
    assert(!/localStorage\.setItem\([^)]*recovery/i.test(html), 'no recovery value written to localStorage');
    assert(html.includes('복구 코드가 없어 패턴을 잊으면 개발자도 복구할 수 없으며, 초기화만 가능합니다.'), 'setup no-recovery warning exact text present');
    assert(html.includes('보안을 위해 최소 6개의 점을 연결해 주세요.'), 'min-6 message present');
    assert(html.includes('PATTERN_MIN_DOTS = 6'), 'PATTERN_MIN_DOTS = 6');
    assert(html.includes('KDF_ITERATIONS = 600000'), 'KDF_ITERATIONS = 600000');
    assert(html.includes('COOLDOWN_5_SEC = 30') && html.includes('COOLDOWN_7_SEC = 300') && html.includes('COOLDOWN_9_SEC = 1800'), 'cooldown tiers 30s / 5min / 30min');
    assert(html.includes("BINDING_ALG = 'keystore-hmac-sha256-v1'"), 'binding algorithm constant');
    assert(html.includes('Android Keystore'), 'Keystore device-binding wording in UI/code');
    assert(html.includes('lockHideLineToggle') && html.includes('setupNoRecoveryNotice'), 'pad-bottom hide-line toggle + notice elements present');
    assert(html.includes('setupPad.setHideLine(false)'), 'setup (2x confirm) pad always shows connecting line');

    // 런타임: 잠금 화면·보안 탭에 복구 코드 UI 없음
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      app.switchTab('security');
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'security tab');
      const secText = app.byId('vaultMain').textContent;
      assert(secText.includes('복구 코드는 없습니다'), 'security tab explains recovery code is gone');
      assert(!secText.includes('복구 코드 재발급') && !secText.includes('새 복구 코드'), 'security tab has no recovery reissue UI');
      assertEq(app.byId('recoveryReissueBtn'), null, 'reissue button element absent');
      assertEq(app.byId('revealScreen'), null, 'reveal screen element absent');
      await app.lock();
      assertEq(app.byId('forgotBtn'), null, 'forgot/recovery button element absent on lock screen');
      assertEq(app.byId('recoveryInput'), null, 'recovery input element absent');
      assertEq(app.errors.length, 0, 'no runtime errors in recovery-removal test');
    } finally { app.cleanup(); }
  });

  /* ---------- 5. 백그라운드/화면 꺼짐 자동 재잠금 + DEK 초기화 + 파일 선택기 예외 ---------- */
  await test('5. 백그라운드·화면 꺼짐(onPause/onStop)·유휴·pagehide 자동 재잠금 + DEK/DOM 즉시 초기화, 파일 선택기 오잠금 방지', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      await app.addNote('자동잠금 메모', 'AUTOLOCK_SECRET_555');
      // 상세 모달을 열어 둔 상태에서 백그라운드 전환
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'detail modal open');
      let p = app.probe();
      assert(p.unlocked && !p.dekNull && !p.dekRawNull && p.itemCount === 2, 'pre-lock probe: unlocked with DEK in memory');
      setHidden(app, true);
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'visibilitychange(hidden) locks vault');
      assert(!app.isVisible('vaultScreen'), 'vault hidden after background');
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'decrypted DOM wiped from vaultMain');
      assert(app.byId('modalRoot').classList.contains('hidden'), 'open detail modal closed & wiped on lock');
      assertEq(app.byId('modalRoot').childNodes.length, 0, 'modal DOM wipe');
      p = app.probe();
      assert(!p.unlocked && p.dekNull && p.dekRawNull && p.settingsNull && p.metaNull && p.itemCount === 0, 'DEK / dekRaw / cache / items cleared immediately on visibility lock');
      setHidden(app, false);
      assert(app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'still on lock screen after visible again');

      // Android onPause() → __aegisNativeAutoLock('pause')
      assertEq(await app.unlockWithPattern(PAT), true, 're-unlock after visibility lock');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      app.window.__aegisNativeAutoLock('pause');
      assert(app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'native onPause auto-locks to lock screen');
      p = app.probe();
      assert(!p.unlocked && p.dekNull && p.dekRawNull && p.itemCount === 0, 'native onPause wipes DEK and decrypted cache');

      // Android onStop() → __aegisNativeAutoLock('stop')
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for onStop test');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 3');
      app.window.__aegisNativeAutoLock('stop');
      assert(app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'native onStop auto-locks to lock screen');

      // 파일 선택기 예외: 선택기 Intent 중에는 잠그지 않고, 선택 완료 후 잠근다
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for picker exemption test');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 4');
      app.switchTab('files');
      await waitFor(() => app.byId('fabBtn'), 3000, 'files fab');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'file picker input created');
      // 선택기 열림 동안 onPause + visibilitychange hidden 이 와도 오잠금 금지
      app.window.__aegisNativeAutoLock('pause');
      setHidden(app, true);
      assert(app.isVisible('vaultScreen') && !app.isVisible('lockScreen'), 'picker guard prevents false auto-lock during system picker');
      p = app.probe();
      assert(p.unlocked && p.pendingLockAfterPicker, 'pendingLockAfterPicker set during picker');
      setHidden(app, false);
      assert(app.isVisible('vaultScreen'), 'returning from picker does not lock before file change event is processed');
      app.setPickerFile(app.makeFile('picked.txt', 'text/plain', 'PICKED_DATA_123'));
      await waitFor(() => app.isVisible('lockScreen'), 6000, 'locks after picked file processed');
      p = app.probe();
      assert(!p.unlocked && p.dekNull && p.itemCount === 0, 'vault locked & DEK wiped after picker returns');
      assertEq(intrusionsOf(app).filter(e => e.r === 'fail' || e.r === 'locked').length, 0, 'picker pause did not count as a failed attempt');

      // 선택 취소(cancel)도 예외 처리 후 잠금
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock after picker lock');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 5');
      app.switchTab('files');
      await waitFor(() => app.byId('fabBtn'), 3000, 'files fab 2');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'file picker input 2');
      setHidden(app, true);
      setHidden(app, false);
      assert(app.isVisible('vaultScreen'), 'still unlocked before cancel event');
      app.byId('filePickerInput').dispatchEvent(new app.window.Event('cancel'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'locks after picker cancel');
      // 저장된 파일 확인
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock to verify picked file saved');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 6');
      app.switchTab('files');
      await waitFor(() => app.document.querySelectorAll('.item-card').length === 1, 3000, 'picked file was saved despite later auto-lock');
      assert(app.byId('vaultMain').textContent.includes('picked.txt'), 'picked.txt listed in vault');

      // 유휴 타임아웃 30초
      app.switchTab('security');
      await waitFor(() => app.byId('idleSelect'), 3000, 'idle select');
      app.byId('idleSelect').value = '30';
      app.byId('idleSelect').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      await sleep(300);
      const realNow = Date.now.bind(Date);
      app.window.Date.now = () => realNow() + 31000;
      await waitFor(() => app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 4000, 'idle timeout lock');
      app.window.Date.now = realNow;
      assertEq(app.byId('vaultMain').childNodes.length, 0, 'decrypted DOM wiped on idle lock');
      p = app.probe();
      assert(!p.unlocked && p.dekNull && p.dekRawNull, 'idle lock wipes DEK');

      // pagehide
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for pagehide test');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 7');
      app.window.dispatchEvent(new app.window.Event('pagehide'));
      assert(app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'pagehide locks to lock screen');
      p = app.probe();
      assert(!p.unlocked && p.dekNull && p.dekRawNull && p.itemCount === 0, 'pagehide wipes DEK');
      // 데이터는 그대로
      assertEq(await app.unlockWithPattern(PAT), true, 'data intact after multiple auto-locks');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 8');
      assert(app.byId('vaultMain').textContent.includes('자동잠금 메모'), 'note still decryptable after locks');
      assertEq(app.errors.length, 0, 'no runtime errors in auto-lock test');
    } finally { app.cleanup(); }
  });

  /* ---------- 6. XSS ---------- */
  await test('6. XSS 페이로드 무해화 (메모·파일명·파일내용·사진파일명)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      const XSS_TITLE = '<img src=x onerror="window.__xssA=1">';
      const XSS_BODY = '<script>window.__xssB=1</script>\n<svg onload="window.__xssC=1"></svg>\n<b onmouseover="window.__xssD=1">bold?</b>';
      await app.addNote(XSS_TITLE, XSS_BODY);
      assertEq(app.document.querySelector('.item-title').textContent, XSS_TITLE, 'malicious note title rendered as literal text');
      assertEq(app.document.querySelectorAll('#vaultMain script, #vaultMain svg, #vaultMain b, #vaultMain img').length, 0, 'no script/svg/b/img element injected by note title');
      assertEq(app.window.__xssA, undefined, 'window.__xssA not set');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'note detail');
      assertEq(app.document.querySelector('.detail-body').textContent, XSS_BODY, 'malicious note body rendered as literal text');
      assertEq(app.document.querySelectorAll('#modalRoot script, #modalRoot svg, #modalRoot b, #modalRoot img').length, 0, 'no injected elements in note detail modal');
      assertEq(app.window.__xssB, undefined, 'window.__xssB not set');
      assertEq(app.window.__xssC, undefined, 'window.__xssC not set');
      app.clickEl(app.byId('detailCloseBtn'));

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

      const XSS_PHOTO = '<svg onload="window.__xssH=1">.png';
      await app.addPhoto(app.makeFile(XSS_PHOTO, 'image/png', makeTinyPng()));
      assertEq(app.document.querySelector('.photo-thumb img').getAttribute('alt'), '_svg onload=_window.__xssH=1__.png', 'photo filename sanitized and rendered literally in alt');
      assertEq(app.document.querySelectorAll('#vaultMain svg').length, 0, 'no svg element injected via photo name');
      assertEq(app.window.__xssH, undefined, 'window.__xssH not set');
      assertEq(app.dialogs.length, 0, 'no alert/confirm/prompt dialog triggered');
      assertEq(app.window.__xssE, undefined, 'window.__xssE not set');

      const html = fs.readFileSync(HTML_PATH, 'utf8');
      assertEq((html.match(/innerHTML/g) || []).length, 0, 'static: innerHTML occurrences = 0');
      assertEq((html.match(/\beval\s*\(/g) || []).length, 0, 'static: eval( occurrences = 0');
      assertEq((html.match(/new\s+Function/g) || []).length, 0, 'static: new Function occurrences = 0');
      assertEq((html.match(/document\.write/g) || []).length, 0, 'static: document.write occurrences = 0');
      assertEq(app.errors.length, 0, 'no runtime errors in XSS test');
    } finally { app.cleanup(); }
  });

  /* ---------- 7. 암호화 백업 v2 ---------- */
  await test('7. 암호화 백업(.aegisvault v2) SAF 저장 브리지 내보내기 → 초기화 → 최초 설정 화면 가져오기 복원(같은 기기 pepper)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      const BACKUP_BODY = 'BACKUP_SECRET_BODY_zzz999';
      await app.addNote('백업 테스트 메모', BACKUP_BODY);
      await app.addPhoto(app.makeFile('backup-photo.png', 'image/png', makeTinyPng()));
      await app.addFile(app.makeFile('backup-doc.txt', 'text/plain', 'BACKUP_FILE_CONTENT_424242'));
      app.switchTab('security');
      await waitFor(() => app.byId('exportBackupBtn'), 3000, 'export button');

      const savesBefore = nb.calls.save.length;
      app.clickEl(app.byId('exportBackupBtn'));
      await waitFor(() => nb.calls.save.length === savesBefore + 1, 5000, 'backup delivered to native SAF bridge');
      const saved = nb.calls.save[nb.calls.save.length - 1];
      assert(/^aegis-vault-\d{8}-\d{4}\.aegisvault$/.test(saved.filename), 'backup filename pattern (*.aegisvault) got ' + saved.filename);
      assertEq(saved.mime, 'application/json', 'backup mime = application/json');
      const backupText = Buffer.from(saved.base64Data, 'base64').toString('utf8');
      let bundle;
      try { bundle = JSON.parse(backupText); } catch (e) { bundle = null; }
      assert(!!bundle, 'backup file is valid JSON');
      assertEq(bundle.format, 'aegisvault', 'backup format');
      assertEq(bundle.version, 2, 'backup version 2');
      assertEq(bundle.kdf, 'PBKDF2-HMAC-SHA256', 'backup kdf metadata');
      assertEq(bundle.iterations, 600000, 'backup iterations 600,000');
      assertEq(bundle.headers.length, 1, 'backup carries 1 opaque header (pattern only)');
      assertEq(bundle.headers[0].binding, 'keystore-hmac-sha256-v1', 'backup header keeps binding field');
      assertEq(bundle.headers[0].it, 600000, 'backup header iterations 600,000');
      assertEq(bundle.items.length, 4, 'backup carries 4 encrypted records (settings + note + photo + file)');
      assertEq(bundle.patternCount, 1, 'backup carries patternCount metadata');
      assertEq(Object.keys(bundle.headers[0]).sort().join(','), 'binding,ct,it,iv,kdf,salt', 'header fields = binding/ct/it/iv/kdf/salt only');
      assertEq(Object.keys(bundle.items[0]).sort().join(','), 'ct,id,iv', 'item fields = id/iv/ct only');
      for (const secret of [BACKUP_BODY, '백업 테스트 메모', 'backup-photo.png', 'backup-doc.txt', 'BACKUP_FILE_CONTENT_424242', PAT_STR, '012587']) {
        assert(!backupText.includes(secret), 'backup file contains NO plaintext: ' + secret);
      }
      assert(app.toastText().includes('저장할 위치'), 'native export toast asks for location');
      app.window.__aegisSaveFileResult('ok');
      assert(app.toastText().includes('저장했습니다'), 'native export success toast');

      // 초기화 (reset)
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'confirm reset modal');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.isVisible('setupScreen'), 8000, 'setup screen after reset');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'reset removed headers');
      assertEq(app.window.localStorage.getItem('av_ptn'), null, 'reset removed pattern count');
      assertEq((await app.dumpStorage()).idb.length, 0, 'reset cleared IDB');
      assert(!app.isVisible('lockScreen') && !app.isVisible('vaultScreen'), 'lock/vault hidden after reset');

      // 잘못된 백업 파일 거부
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
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') && JSON.parse(app.window.localStorage.getItem('av_hdrs')).list.length === 1, 8000, 'header restored');
      await waitFor(() => app.isVisible('lockScreen'), 6000, 'lock screen after import');
      assert(!app.isVisible('setupScreen'), 'setup screen hidden after valid import');
      assertEq(ptnOf(app).count, 1, 'pattern count restored from backup');
      await waitFor(async () => (await app.dumpStorage()).idb.length === 4, 8000, 'items restored');
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock restored vault with original pattern (same device pepper)');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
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

  /* ---------- 8. Android 정적 · APK 검증 ---------- */
  await test('8. Android 정적·APK 검증: FLAG_SECURE·Keystore 브리지·SAF 저장·onPause/onStop 자동잠금·INTERNET 0·서명·versionCode 8/1.0.7·내장 해시 일치', async () => {
    const mainJava = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/java/com/aegisvault/app/MainActivity.java'), 'utf8');
    assert(mainJava.includes('WindowManager.LayoutParams.FLAG_SECURE'), 'MainActivity.java references FLAG_SECURE');
    assert(/getWindow\(\)\.setFlags\(\s*WindowManager\.LayoutParams\.FLAG_SECURE,\s*WindowManager\.LayoutParams\.FLAG_SECURE\s*\)/.test(mainJava), 'MainActivity applies FLAG_SECURE in setFlags');
    assert(mainJava.includes('void onCreate'), 'FLAG_SECURE applied in onCreate');
    assert(mainJava.includes('public void onResume'), 'FLAG_SECURE re-applied onResume');
    assert((mainJava.match(/applySecureWindow\(\)/g) || []).length >= 2, 'FLAG_SECURE helper invoked from onCreate and onResume');
    assert(mainJava.includes('setMediaPlaybackRequiresUserGesture(false)'), 'MainActivity disables mediaPlaybackRequiresUserGesture for door video');
    // Keystore 기기 바인딩 브리지
    assert(mainJava.includes('addJavascriptInterface(new LockOnNativeBridge(), "LockOnNative")'), 'LockOnNative JS bridge registered');
    assert(mainJava.includes('@JavascriptInterface'), 'bridge methods annotated @JavascriptInterface');
    assert(mainJava.includes('"AndroidKeyStore"'), 'uses AndroidKeyStore provider');
    assert(mainJava.includes('KEY_ALIAS = "lockon_device_master_key"'), 'Keystore master key alias lockon_device_master_key');
    assert(mainJava.includes('KEY_ALGORITHM_AES'), 'AES key in Keystore');
    assert(mainJava.includes('BLOCK_MODE_GCM') && mainJava.includes('ENCRYPTION_PADDING_NONE'), 'AES-256-GCM key config');
    assert(mainJava.includes('setKeySize(256)'), 'AES-256 key size');
    assert(mainJava.includes('PEPPER_BYTES = 32'), '32-byte SecureRandom pepper');
    assert(mainJava.includes('new SecureRandom()'), 'SecureRandom used for pepper');
    assert(mainJava.includes('getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)'), 'pepper encrypted in MODE_PRIVATE SharedPreferences');
    assert(mainJava.includes('PREF_PEPPER_CT = "encrypted_pepper"') && mainJava.includes('PREF_PEPPER_IV = "pepper_iv"'), 'stores encrypted_pepper + pepper_iv');
    assert(mainJava.includes('HmacSHA256'), 'HMAC-SHA256(pepper, input) in native');
    assert(/public String deriveBinding\(String input\)/.test(mainJava), 'bridge exposes deriveBinding(input) returning HMAC result only');
    assert(!/public\s+(String|byte\[\])\s+\w*[Pp]epper\s*\(/.test(mainJava), 'no bridge method exposes the raw pepper');
    assert(mainJava.includes('Arrays.fill(pepper, (byte) 0)'), 'pepper byte array zeroed after HMAC');
    // SAF 파일 저장
    assert(mainJava.includes('Intent.ACTION_CREATE_DOCUMENT'), 'SAF ACTION_CREATE_DOCUMENT save intent used');
    assert(mainJava.includes('Intent.CATEGORY_OPENABLE') && mainJava.includes('Intent.EXTRA_TITLE'), 'SAF openable category + EXTRA_TITLE filename');
    assert(mainJava.includes('public String saveDocument('), 'bridge exposes saveDocument(filename, mime, base64)');
    assert(mainJava.includes('startActivityForResult(intent, REQ_SAVE_DOCUMENT)'), 'SAF intent started for result');
    assert(mainJava.includes('getContentResolver().openOutputStream(uri)'), 'writes decrypted bytes to chosen document URI');
    assert(mainJava.includes('suppressNextAutoLock = true'), 'auto-lock suppression flag set during SAF save intent');
    assert(mainJava.includes('protected void onActivityResult'), 'SAF result handled in onActivityResult');
    assert(mainJava.includes('__aegisSaveFileResult'), 'save result reported back to JS');
    assert(mainJava.includes('Arrays.fill(bytes, (byte) 0)'), 'pending plaintext bytes zeroed after save');
    // onPause/onStop 자동 재잠금
    assert(/public void onPause\(\)[\s\S]{0,220}notifyJsAutoLock\("pause"\)/.test(mainJava), 'onPause triggers JS auto-lock');
    assert(/public void onStop\(\)[\s\S]{0,220}notifyJsAutoLock\("stop"\)/.test(mainJava), 'onStop triggers JS auto-lock');
    assert(mainJava.includes('__aegisNativeAutoLock'), 'native auto-lock calls window.__aegisNativeAutoLock');
    assert(/public void onPause\(\)[\s\S]{0,120}suppressNextAutoLock\)\s*return;/.test(mainJava), 'onPause respects suppressNextAutoLock');
    assert(/public void onStop\(\)[\s\S]{0,120}suppressNextAutoLock\)\s*return;/.test(mainJava), 'onStop respects suppressNextAutoLock');

    const manifest = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/AndroidManifest.xml'), 'utf8');
    assert(manifest.includes('android:allowBackup="false"'), 'Manifest disables adb/cloud backup');
    assert(manifest.includes('android:hardwareAccelerated="true"'), 'Manifest enables hardware acceleration');
    assert(!manifest.includes('android.permission.INTERNET'), 'Manifest requests NO INTERNET permission (fully offline)');
    assert(!manifest.includes('WRITE_EXTERNAL_STORAGE') && !manifest.includes('READ_EXTERNAL_STORAGE'), 'SAF save needs NO storage permissions');
    const strings = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values/strings.xml'), 'utf8');
    assert(strings.includes('<string name="app_name">락온</string>'), 'launcher app_name = 락온 (LockOn)');
    assert(strings.includes('<string name="title_activity_main">락온</string>'), 'activity label = 락온');
    const stringsEn = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values-en/strings.xml'), 'utf8');
    assert(stringsEn.includes('<string name="app_name">LockOn</string>'), 'values-en app_name = LockOn');
    assert(stringsEn.includes('<string name="title_activity_main">LockOn</string>'), 'values-en activity label = LockOn');
    const gradle = fs.readFileSync(path.join(PROJECT, 'android/app/build.gradle'), 'utf8');
    assert(gradle.includes('applicationId "com.aegisvault.app"'), 'applicationId com.aegisvault.app (unchanged)');
    assert(gradle.includes('versionName "1.0.7"'), 'gradle versionName 1.0.7');
    assert(gradle.includes('versionCode 8'), 'gradle versionCode 8');
    const capCfg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'capacitor.config.json'), 'utf8'));
    assertEq(capCfg.appId, 'com.aegisvault.app', 'capacitor appId');
    assertEq(capCfg.appName, '락온', 'capacitor appName 락온');
    assertEq(capCfg.webDir, 'www', 'capacitor webDir');
    const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'package.json'), 'utf8'));
    assertEq(pkg.version, '1.0.7', 'package.json version = 1.0.7');

    const html = fs.readFileSync(HTML_PATH, 'utf8');
    const htmlNoLocalHost = html.split('https://lockon.local').join('');
    assert(!/https?:\/\//.test(htmlNoLocalHost), 'index.html has ZERO external http(s) URLs (only local virtual host https://lockon.local)');
    assert(html.includes("default-src 'none'"), 'strict CSP meta present (default-src none)');
    assert(html.includes("connect-src 'none'"), 'CSP blocks network connections');
    assert(html.includes("object-src 'none'"), 'CSP blocks plugins/objects');
    assert(html.includes('PBKDF2') && html.includes('600000') && html.includes('AES-GCM'), 'PBKDF2 600,000 + AES-GCM in code');
    assert(!/<script[^>]+src=/i.test(html), 'no external script src');

    // APK checks
    const apkPath = path.join(PROJECT, 'apk/lockon-v1.0.7.apk');
    assert(fs.existsSync(apkPath), 'APK exists at project apk/ path: ' + apkPath);
    const dlApk = '/workspace/downloads/락온-LockOn-테스트-v1.0.7.apk';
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
    assert(badging.includes("package: name='com.aegisvault.app' versionCode='8' versionName='1.0.7'"), 'aapt badging package/version correct (versionCode 8, versionName 1.0.7)');
    assert(badging.includes("application-label:'락온'"), "aapt badging application-label = '락온'");
    assert(!badging.includes("uses-permission: name='android.permission.INTERNET'"), 'APK requests no INTERNET permission');
    const perms = badging.split('\n').filter(l => l.startsWith('uses-permission:'));
    assert(perms.every(l => l.includes('com.aegisvault.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION')), 'APK requests no android.permission.* (only AndroidX-internal signature permission)');
    assert(!perms.some(l => l.includes('android.permission.')), 'APK requests zero system permissions (no INTERNET/storage)' + (perms.length ? ' got ' + perms.join(' | ') : ''));
    // embedded index.html hash vs www/index.html
    const wwwHash = sha(HTML_PATH);
    const py = 'import zipfile,hashlib; z=zipfile.ZipFile(' + JSON.stringify(apkPath) + '); d=z.read("assets/public/index.html"); print(hashlib.sha256(d).hexdigest(), len(d))';
    const embeddedOut = cp.execFileSync('python3', ['-c', py]).toString().trim().split(' ');
    assertEq(embeddedOut[0], wwwHash, 'APK assets/public/index.html SHA-256 == www/index.html');
    assertEq(parseInt(embeddedOut[1], 10), fs.statSync(HTML_PATH).size, 'APK embedded index.html size matches www/index.html');
    for (const asset of ['lockon-logo.png', 'vault-door-closed.png', 'vault-door-open.mp4', 'vault-door-open-anim.webp']) {
      const pyA = 'import zipfile,hashlib; z=zipfile.ZipFile(' + JSON.stringify(apkPath) + '); d=z.read("assets/public/' + asset + '"); print(hashlib.sha256(d).hexdigest(), len(d))';
      const outA = cp.execFileSync('python3', ['-c', pyA]).toString().trim().split(' ');
      assertEq(outA[0], sha(path.join(PROJECT, 'www', asset)), 'APK assets/public/' + asset + ' SHA-256 == www/' + asset);
      assertEq(parseInt(outA[1], 10), fs.statSync(path.join(PROJECT, 'www', asset)).size, 'APK embedded ' + asset + ' size matches www');
    }
    // 컴파일된 dex 에 네이티브 브리지가 실제 포함됐는지 확인
    const pyDex = 'import zipfile; z=zipfile.ZipFile(' + JSON.stringify(apkPath) + '); ds=[z.read(n) for n in z.namelist() if n.endswith(".dex")]; b=b"".join(ds); ks=[b"LockOnNative", b"lockon_device_master_key", b"android.intent.action.CREATE_DOCUMENT", b"deriveBinding", b"saveDocument", b"lockon_secure_prefs", b"HmacSHA256", b"VaultBlobCipher", b"lockon.local", b"LKB1", b"setSessionKey", b"lockSession", b"pickImportBlob", b"exportBlob", b"deleteBlob", b"wipeBlobs"]; print(len(b), *[b.count(k) for k in ks])';
    const dexOut = cp.execFileSync('python3', ['-c', pyDex]).toString().trim().split(' ').map(Number);
    assert(dexOut[0] > 1000, 'dex present in APK');
    assert(dexOut[1] >= 1, 'compiled dex contains LockOnNative bridge');
    assert(dexOut[2] >= 1, 'compiled dex contains lockon_device_master_key alias');
    assert(dexOut[3] >= 1, 'compiled dex contains android.intent.action.CREATE_DOCUMENT');
    assert(dexOut[4] >= 1 && dexOut[5] >= 1, 'compiled dex contains deriveBinding + saveDocument');
    assert(dexOut[6] >= 1 && dexOut[7] >= 1, 'compiled dex contains lockon_secure_prefs + HmacSHA256');
    assert(dexOut[8] >= 1, 'compiled dex contains VaultBlobCipher class');
    assert(dexOut[9] >= 1, 'compiled dex contains lockon.local virtual host');
    assert(dexOut[10] >= 1, 'compiled dex contains LKB1 blob magic');
    assert(dexOut[11] >= 1 && dexOut[12] >= 1, 'compiled dex contains setSessionKey + lockSession');
    assert(dexOut[13] >= 1 && dexOut[14] >= 1 && dexOut[15] >= 1, 'compiled dex contains pickImportBlob + exportBlob + deleteBlob');
    assert(dexOut[16] >= 1, 'compiled dex contains wipeBlobs');
  });

  /* ---------- 9. 보안 탭 · 패턴 변경 · 선 숨기기 ---------- */
  await test('9. 보안 탭(패턴 변경·기기 바인딩 배지·선 숨기기·자동 잠금·자폭) · 패턴 변경 6점 미만 거부 · 옛 패턴 무효화', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      await app.addNote('패턴 변경 테스트 메모', 'PATTERN_CHANGE_SECRET_77a1');
      app.switchTab('security');
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'security tab rendered');

      const secText = app.byId('vaultMain').textContent;
      for (const want of ['패턴 변경', '기기 바인딩', '패턴 선 숨기기', '유휴 자동 잠금', '연속 10회 실패 시 자동 소거', '백업 내보내기', '모든 금고 데이터 삭제', '침입 시도 로그', '600,000회']) {
        assert(secText.includes(want), 'security tab contains: ' + want);
      }
      for (const gone of ['복구 코드 재발급', '마스터 PIN', '비밀 수식', '미끼', 'PIN 변경', '미끼 금고']) {
        assert(!secText.includes(gone), 'security tab no longer contains: ' + gone);
      }
      assertEq(app.byId('deviceBindingBadge').textContent, '기기 바인딩 활성', 'device binding badge active with native bridge');
      assert(app.byId('deviceBindingStatus').textContent.includes('TEE'), 'device binding status reports hardware-backed TEE');
      assertEq(app.byId('pinNew'), null, 'master PIN change form removed');
      assertEq(app.byId('triggerInput'), null, 'secret formula trigger form removed');
      assertEq(app.byId('decoyPin'), null, 'decoy PIN form removed');

      // 패턴 선 숨기기 토글 (av_ui)
      assertEq(app.byId('hideLineToggle').checked, false, 'hide-line toggle default off');
      app.byId('hideLineToggle').checked = true;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(uiPrefOf(app).hidePatternLine, true, 'hide-line option persisted ON');
      assertEq(Object.keys(uiPrefOf(app)).sort().join(','), 'hidePatternLine', 'av_ui stores boolean hidePatternLine only');
      app.byId('hideLineToggle').checked = false;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(app.window.localStorage.getItem('av_ui'), null, 'hide-line option OFF clears preference');

      // 패턴 변경: 5점 거부 → 6점 2회 교체 (헤더 1개 유지)
      app.clickEl(app.byId('patternChangeBtn'));
      await waitFor(() => app.byId('patternCancelBtn') && app.byId('patternSetupPad'), 3000, 'pattern change pad');
      app.drawPattern(SHORT5, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('최소 6개'), 3000, 'change min-6 rejected');
      assertEq(headersOf(app).length, 1, 'rejected short change leaves header untouched');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'change confirm stage');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternChangeBtn'), 20000, 'pattern changed');
      const hdrAfter = headersOf(app);
      assertEq(hdrAfter.length, 1, 'pattern change replaces the single header in place');
      assertEq(hdrAfter[0].it, 600000, 'changed header still 600,000 iterations');
      assertEq(hdrAfter[0].binding, 'keystore-hmac-sha256-v1', 'changed header still device-bound');
      assertEq(ptnOf(app).count, 1, 'pattern count stays 1');
      assertEq(await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER }), null, 'old pattern no longer decrypts any header');
      const pat2Map = await cryptoMapForSecret(app, PAT2_STR, { pepper: PEPPER });
      assert(!!pat2Map && pat2Map.meta.type === 'pattern', 'new pattern decrypts its header');

      // 패드 하단(잠금 화면) 선 숨기기 토글 — 같은 av_ui boolean에 저장
      assert(app.byId('lockHideLineToggle') !== null, 'pad-bottom hide-line toggle present on lock screen');
      assertEq(app.byId('lockHideLineToggle').checked, false, 'lock screen hide-line toggle default off');
      app.byId('lockHideLineToggle').checked = true;
      app.byId('lockHideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(uiPrefOf(app).hidePatternLine, true, 'lock screen toggle persists hidePatternLine ON');
      await app.unlockWithPattern(PAT2);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      app.switchTab('security');
      await waitFor(() => app.byId('hideLineToggle'), 3000, 'security hide toggle after unlock');
      assertEq(app.byId('hideLineToggle').checked, true, 'security tab toggle reflects pad-bottom toggle');
      app.byId('hideLineToggle').checked = false;
      app.byId('hideLineToggle').dispatchEvent(new app.window.Event('change', { bubbles: true }));
      assertEq(app.window.localStorage.getItem('av_ui'), null, 'toggle OFF clears av_ui preference');

      // 잠금 → 옛 패턴 거부 → 새 패턴 성공
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => guardOf(app).fails === 1, 12000, 'old pattern rejected after change');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'old pattern no longer unlocks');
      assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'mismatch notice after old pattern');
      assertEq(await app.unlockWithPattern(PAT2), true, 'new pattern unlocks after change');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      assert(app.byId('vaultMain').textContent.includes('패턴 변경 테스트 메모'), 'data intact after pattern change');
      assertEq(app.errors.length, 0, 'no runtime errors in pattern change test');
    } finally { app.cleanup(); }
  });

  /* ---------- 10. Keystore 기기 바인딩 & fallback ---------- */
  await test('10. Keystore 기기 바인딩: 브리지 있으면 HMAC+600,000회, 없으면 graceful fallback(배지)·바인딩 금고 차단·다른 pepper 거부·브리지 오류 안전 처리', async () => {
    // (a) 브리지 있음: 바인딩 헤더 + pepper 없이 복호화 불가
    const nb = makeNativeBridge(PEPPER);
    const bound = bootApp({ nativeBridge: nb.bridge });
    let boundDump;
    try {
      await bound.setupVault(PAT);
      bound.skipDoor();
      await waitFor(() => !bound.isVisible('doorOverlay'), 3000, 'door skipped');
      const hb = headersOf(bound)[0];
      assertEq(hb.binding, 'keystore-hmac-sha256-v1', 'bound vault header carries binding marker');
      assertEq(await cryptoMapForSecret(bound, PAT_STR), null, 'bound header undecryptable without pepper');
      const m = await cryptoMapForSecret(bound, PAT_STR, { pepper: PEPPER });
      assert(!!m && m.meta.type === 'pattern', 'bound header decryptable with HMAC(pepper, pattern)');
      assert(nb.calls.derive.length >= 1 && nb.calls.derive.every(x => x === PAT_STR), 'native HMAC received only the pattern string');
      boundDump = await bound.dumpStorage();
    } finally { bound.cleanup(); }

    // (b) 브리지 없음(브라우저·미니앱): binding 'none' + 600,000회 + 미지원 배지
    const plain = bootApp();
    try {
      await plain.setupVault(PAT);
      plain.skipDoor();
      await waitFor(() => !plain.isVisible('doorOverlay'), 3000, 'door skipped (plain)');
      const hp = headersOf(plain)[0];
      assertEq(hp.binding, 'none', 'browser/mini-app vault header binding = none');
      assertEq(hp.it, 600000, 'fallback still uses PBKDF2 600,000');
      const pm = await cryptoMapForSecret(plain, PAT_STR);
      assert(!!pm && pm.meta.type === 'pattern', 'fallback vault decrypts with plain pattern + 600,000');
      plain.switchTab('security');
      await waitFor(() => plain.byId('deviceBindingBadge'), 3000, 'security tab (plain)');
      assertEq(plain.byId('deviceBindingBadge').textContent, '기기 바인딩 미지원', 'fallback shows unsupported badge');
      assert(plain.byId('deviceBindingStatus').textContent.includes('브라우저·미니앱'), 'fallback status explains browser/mini-app mode');
      assert(plain.byId('deviceBindingStatus').textContent.includes('600,000'), 'fallback status mentions 600,000 PBKDF2');
      assertEq(plain.errors.length, 0, 'no runtime errors in fallback app');
    } finally { plain.cleanup(); }

    // (c) 바인딩된 금고 저장소를 브리지 없는 환경에서 열면 차단(실패 카운트 증가 없음)
    const noBridge = bootApp({ seedLocal: boundDump.local });
    try {
      await noBridge.seedIdb(boundDump.idb);
      await waitFor(() => noBridge.isVisible('lockScreen'), 4000, 'lock screen for bound vault');
      noBridge.drawPattern(PAT, { canvas: noBridge.byId('patternPad') });
      await waitFor(() => noBridge.byId('lockStatus').textContent.includes('이 기기의 보안 키'), 12000, 'binding unavailable message');
      assert(noBridge.byId('vaultScreen').classList.contains('hidden'), 'bound vault stays locked without Keystore bridge');
      assertEq(guardOf(noBridge).fails || 0, 0, 'binding-unavailable does not count as wrong pattern');
      assert(!noBridge.isVisible('busyOverlay'), 'spinner hidden after binding-blocked attempt');
      assertEq(noBridge.errors.length, 0, 'no runtime errors in binding-blocked app');
    } finally { noBridge.cleanup(); }

    // (d) 다른 기기(다른 pepper)로 복사해 온 바인딩 금고 → 복호화 실패(오패턴 처리)
    const other = bootApp({ nativeBridge: makeNativeBridge('OTHER_DEVICE_PEPPER_987654321').bridge, seedLocal: boundDump.local });
    try {
      await other.seedIdb(boundDump.idb);
      await waitFor(() => other.isVisible('lockScreen'), 4000, 'lock screen (other pepper)');
      other.drawPattern(PAT, { canvas: other.byId('patternPad') });
      await waitFor(() => guardOf(other).fails === 1, 12000, 'different pepper treated as wrong pattern');
      assert(other.byId('vaultScreen').classList.contains('hidden'), 'bound vault cannot be opened with another device pepper');
      assertEq(other.errors.length, 0, 'no runtime errors in wrong-pepper app');
    } finally { other.cleanup(); }

    // (e) 브리지 오류(deriveBinding throw) 시 생성 실패 안전 처리 → 복구 후 재시도 성공
    const opts = { deriveError: true };
    const nbErr = makeNativeBridge(PEPPER, opts);
    const errApp = bootApp({ nativeBridge: nbErr.bridge });
    try {
      await waitFor(() => errApp.isVisible('setupScreen'), 4000, 'setup (bridge error)');
      errApp.drawPattern(PAT, { canvas: errApp.byId('setupPad') });
      await waitFor(() => errApp.byId('setupTitle').textContent.includes('한 번 더'), 3000, 'confirm (bridge error)');
      errApp.drawPattern(PAT, { canvas: errApp.byId('setupPad') });
      await waitFor(() => errApp.byId('setupMsg').textContent.includes('금고 생성 중 오류'), 12000, 'bridge error surfaced');
      assert(!errApp.isVisible('busyOverlay'), 'spinner closed after bridge error');
      assert(!errApp.byId('setupPad').classList.contains('disabled'), 'setup pad re-enabled after bridge error');
      assertEq(errApp.window.localStorage.getItem('av_hdrs'), null, 'no headers saved when binding failed');
      opts.deriveError = false;
      const ret = await errApp.setupVault(PAT);
      assertEq(ret, null, 'retry after bridge error succeeds');
      assert(errApp.isVisible('vaultScreen'), 'vault opens after retry');
      assertEq(headersOf(errApp)[0].binding, 'keystore-hmac-sha256-v1', 'retry vault is device-bound');
      assertEq(errApp.errors.length, 0, 'no runtime errors in bridge-error app');
    } finally { errApp.cleanup(); }
  });

  /* ---------- 11a. v1.0.3 금고 호환·마이그레이션 ---------- */
  await test('11a. v1.0.3 금고(패턴+복구 코드 헤더, 310,000회) 호환: 패턴으로 1회 해제 → 복구 코드 헤더 삭제 + 600,000회·기기 바인딩 재포장, 데이터 유지', async () => {
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show b64b775:www/index.html').toString();
    assert(legacyHtml.includes('<meta name="app-version" content="1.0.3">'), 'legacy fixture is the real v1.0.3 HTML');
    const TITLE = 'v1.0.3 레거시 금고 메모';
    const BODY = 'LEGACY_V103_SECRET_b64b';
    let oldDump;
    {
      const oldApp = bootApp({ html: legacyHtml });
      try {
        await oldApp.setupVault(PAT); // v1.0.3: 패턴 2회 → 복구 코드 확인 → 금고 시작하기
        await oldApp.addNote(TITLE, BODY);
        oldDump = await oldApp.dumpStorage();
        const oh = JSON.parse(oldDump.local.av_hdrs).list;
        assertEq(oh.length, 2, 'v1.0.3 fixture has pattern + recovery headers (2)');
        assertEq(oh[0].it, 310000, 'v1.0.3 header iterations 310,000');
        assert(!('binding' in oh[0]), 'v1.0.3 header has no device binding');
      } finally { oldApp.cleanup(); }
    }

    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge, seedLocal: oldDump.local });
    try {
      await app.seedIdb(oldDump.idb);
      await waitFor(() => app.isVisible('lockScreen'), 4000, 'v1.0.4 boots to lock screen for v1.0.3 vault');
      assertEq(headersOf(app).length, 2, 'v1.0.3 headers loaded untouched before unlock');
      assertEq(await app.unlockWithPattern(PAT), true, 'v1.0.3 pattern opens the vault in v1.0.4');
      app.skipDoor();
      await waitFor(() => app.byId('migrationNoticeOkBtn'), 3000, 'legacy migration notice shown after door');
      const noticeText = app.byId('migrationNoticeText').textContent;
      assert(noticeText.includes('복구 코드 키를 삭제'), 'migration notice explains recovery key deletion');
      assert(noticeText.includes('600,000회'), 'migration notice mentions 600,000 iterations');
      assert(noticeText.includes('Android Keystore 기기 바인딩'), 'migration notice mentions Keystore device binding');
      app.clickEl(app.byId('migrationNoticeOkBtn'));
      await waitFor(() => !app.byId('migrationNoticeOkBtn'), 2000, 'migration notice closed');

      const hdrs = headersOf(app);
      assertEq(hdrs.length, 1, 'recovery header deleted; single pattern header remains');
      assertEq(hdrs[0].it, 600000, 'rewrapped pattern header uses 600,000 iterations');
      assertEq(hdrs[0].binding, 'keystore-hmac-sha256-v1', 'rewrapped pattern header is device-bound');
      assertEq(await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER }).then(m => m && m.meta.type), 'pattern', 'migrated header decrypts with HMAC(pepper, pattern)');
      const cmap = await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER });
      const settingsRec = cmap.decrypted.find(o => o.kind === 'settings');
      assert(settingsRec && !('recoverySalt' in settingsRec), 'settings.recoverySalt removed after migration');
      assertEq(settingsRec.patternSalt, hdrs[0].salt, 'settings.patternSalt points to rewrapped header');
      assert(cmap.decrypted.some(o => o.kind === 'note' && o.title === TITLE && o.body === BODY), 'v1.0.3 note data preserved byte-for-byte');
      assert(app.byId('vaultMain').textContent.includes(TITLE), 'migrated vault renders legacy note');

      // 두 번째 해제부터는 마이그레이션 안내 없음
      await app.lock();
      assertEq(await app.unlockWithPattern(PAT), true, 'migrated vault unlocks with same pattern');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      await sleep(700);
      assertEq(app.byId('migrationNoticeOkBtn'), null, 'no migration notice on subsequent unlocks');
      assertEq(headersOf(app).length, 1, 'header count stays 1');
      assertEq(app.errors.length, 0, 'no runtime errors in v1.0.3 migration test');
    } finally { app.cleanup(); }
  });

  /* ---------- 11b. v1.0.0 PIN 금고 마이그레이션 ---------- */
  await test('11b. v1.0.0 PIN 금고 마이그레이션: 기존 PIN으로 열기(복구 코드 헤더 삭제) → 6점 패턴 등록(PIN 헤더 제거) → 패턴 전용', async () => {
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show 96038a9:www/index.html').toString();
    assert(legacyHtml.includes('<meta name="app-version" content="1.0.0">'), 'legacy fixture is the real v1.0.0 HTML');
    const LEGACY_TITLE = 'v1.0.0 레거시 메모';
    const LEGACY_BODY = 'LEGACY_V100_SECRET_5a6b';
    let oldDump;
    {
      const oldApp = bootApp({ html: legacyHtml });
      try {
        await oldApp.createLegacyVaultOldHtml(oldApp, PIN);
        await oldApp.addNote(LEGACY_TITLE, LEGACY_BODY);
        oldDump = await oldApp.dumpStorage();
        assertEq(oldDump.idb.length, 2, 'v1.0.0 vault has settings + note records');
        assertEq(JSON.parse(oldDump.local.av_hdrs).list.length, 2, 'v1.0.0 vault has pin + recovery headers');
      } finally { oldApp.cleanup(); }
    }

    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge, seedLocal: oldDump.local });
    try {
      await app.seedIdb(oldDump.idb);
      await waitFor(() => app.isVisible('lockScreen'), 4000, 'v1.0.4 boots to lock screen for legacy PIN vault');
      assert(app.byId('lockPatternPane').classList.contains('hidden'), 'pattern pad hidden (no pattern yet in legacy vault)');
      assert(!app.byId('pinPane').classList.contains('hidden'), 'legacy PIN pad shown for PIN-only vault');
      assertEq(app.byId('lockTitle').textContent, '이전 버전 금고', 'legacy lock title');
      assert(app.byId('lockStatus').textContent.includes('기존 비밀번호'), 'legacy migration guidance shown');
      assertEq(app.byId('forgotBtn'), null, 'legacy mode has no recovery-code button either');

      // 잘못된 기존 PIN 거부
      app.clickLockPin('111111');
      await waitFor(() => guardOf(app).fails === 1, 12000, 'legacy wrong PIN fails=1');
      assert(app.byId('vaultScreen').classList.contains('hidden'), 'wrong legacy PIN does not unlock');
      assertEq(intrusionsOf(app)[0].r, 'fail', 'legacy wrong PIN logged as fail');

      // 올바른 기존 PIN → 금고 열림 → 복구 코드 헤더 삭제 안내
      clearCooldownOnly(app);
      app.clickLockPin(PIN);
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'legacy PIN opens vault in v1.0.4');
      app.skipDoor();
      await waitFor(() => app.byId('migrationNoticeOkBtn'), 3000, 'legacy PIN migration notice');
      assert(app.byId('migrationNoticeText').textContent.includes('복구 코드 키를 삭제'), 'PIN unlock notice: recovery key removed');
      assert(app.byId('migrationNoticeText').textContent.includes('새 패턴'), 'PIN unlock notice guides to register new pattern');
      app.clickEl(app.byId('migrationNoticeOkBtn'));
      await waitFor(() => !app.byId('migrationNoticeOkBtn'), 2000, 'notice closed');
      assertEq(headersOf(app).length, 1, 'recovery header removed on PIN unlock; PIN header kept until pattern registered');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'v1.0.0 note decrypted');

      // 보안 탭에서 5점 패턴 거부 → 6점 패턴 등록 → PIN 헤더 제거 + 600,000회·바인딩 패턴 헤더
      app.switchTab('security');
      await waitFor(() => app.byId('patternSetupPad'), 4000, 'legacy pattern setup pad');
      app.drawPattern(SHORT5, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('최소 6개'), 3000, 'legacy registration rejects 5 dots');
      app.drawPattern(PAT_L, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'legacy pattern confirm');
      app.drawPattern(PAT_L, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternChangeBtn'), 20000, 'legacy pattern registered');
      const hdrs = headersOf(app);
      assertEq(hdrs.length, 1, 'PIN + recovery headers gone; single pattern header remains');
      assertEq(hdrs[0].it, 600000, 'new pattern header uses 600,000 iterations');
      assertEq(hdrs[0].binding, 'keystore-hmac-sha256-v1', 'new pattern header is device-bound');
      assertEq(ptnOf(app).count, 1, 'pattern count = 1 after legacy migration');
      const patMap = await cryptoMapForSecret(app, PAT_L_STR, { pepper: PEPPER });
      assert(!!patMap && patMap.meta.type === 'pattern', 'migrated pattern header decrypts with pattern + pepper');
      assert(patMap.decrypted.some(o => o.kind === 'note' && o.title === LEGACY_TITLE && o.body === LEGACY_BODY), 'v1.0.0 note data preserved');

      // 잠금 → 이제 패턴 전용 화면 → 패턴으로 열기
      await app.lock();
      assert(!app.byId('lockPatternPane').classList.contains('hidden') && app.byId('pinPane').classList.contains('hidden'), 'after migration lock screen is pattern-only');
      assert(await app.unlockWithPattern(PAT_L), 'migrated vault opens with new 6-dot pattern');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      assert(app.byId('vaultMain').textContent.includes(LEGACY_TITLE), 'migrated note decrypted via pattern');
      assertEq(app.errors.length, 0, 'no runtime errors in v1.0.0 migration test');
    } finally { app.cleanup(); }
  });

  /* ---------- 12. 정적 보안 검사 ---------- */
  await test('12. v1.0.7 정적 보안 검사: 위장/미끼/계산기 잔재 0, 패턴 평문 저장 금지, 필수 상수·함수·문구, i18n(av_lang)', async () => {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(html.includes('<meta name="app-version" content="1.0.7">'), 'index.html app-version = 1.0.7');
    assert(html.includes("var APP_VERSION = '1.0.7'"), 'APP_VERSION = 1.0.7');
    const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'package.json'), 'utf8'));
    assertEq(pkg.version, '1.0.7', 'package.json version = 1.0.7');

    // 미끼 금고·계산기·마스터 PIN·비밀 수식 UI 잔재 없음
    assert(!html.includes('미끼'), 'no decoy vault wording anywhere in index.html');
    assert(!/DURESS/.test(html), 'no DURESS section');
    assert(!html.includes('decoyPin') && !html.includes('decoyCreateBtn') && !html.includes('decoyChangeBtn') && !html.includes('decoyMsg'), 'no decoy vault UI ids');
    assert(!html.includes('decoyConfigured:') && !html.includes('wipeDecoy:'), 'no decoy settings/options written');
    assert(html.includes('o.wipeDecoy !== undefined'), 'legacy wipeDecoy option only read for cleanup');
    assert(html.includes("meta.kindId === 'decoy'"), 'legacy decoy headers are explicitly ignored (never unlocked)');
    assert(!html.includes('calcScreen') && !html.includes('calcKeypad') && !html.includes('calcMain') && !html.includes('calcDisplay'), 'calculator disguise screen fully removed');
    assert(!html.includes('calc-key') && !html.includes('EQ_LONGPRESS') && !html.includes('checkSecretTrigger'), 'calculator keys / long-press / secret trigger logic removed');
    assert(!html.includes('pinNew') && !html.includes('pinChangeBtn') && !html.includes('pinStrength') && !html.includes('showSetupModal'), 'master PIN setup/change UI removed');
    assert(!html.includes('triggerInput'), 'secret formula trigger input removed');
    assert(html.includes("LS_TRIG = 'av_trig'") && html.includes('removeItem(LS_TRIG)'), 'legacy trigger key constant kept only for cleanup');
    assert(!html.includes('createDecoyVault') && !html.includes('DECOY_PHOTO'), 'decoy vault creation logic removed');

    // v1.0.4 필수 상수·로직
    assert(html.includes('PATTERN_MIN_DOTS = 6'), 'PATTERN_MIN_DOTS = 6');
    assert(html.includes('KDF_ITERATIONS = 600000'), 'KDF_ITERATIONS = 600000');
    assert(html.includes('WIPE_THRESHOLD = 10'), 'WIPE_THRESHOLD = 10');
    assert(html.includes('function cooldownFor(fails)'), 'cooldownFor implemented');
    assert(html.includes('if (fails >= 9) return COOLDOWN_9_SEC;') && html.includes('if (fails >= 7) return COOLDOWN_7_SEC;') && html.includes('if (fails >= 5) return COOLDOWN_5_SEC;'), 'cooldown thresholds 5/7/9');
    assert(html.includes('keystore-hmac-sha256-v1'), 'binding algorithm tag present');
    assert(html.includes('function getNativeBridge()') && html.includes('function resolveHeaderSecret(') && html.includes('function bindSecret('), 'native binding helpers present');
    assert(html.includes('window.LockOnNative') && html.includes('deriveBinding('), 'JS calls LockOnNative.deriveBinding');
    assert(html.includes('window.__aegisNativeAutoLock') && html.includes('window.__aegisSaveFileResult'), 'native hooks exposed to Android');
    assert(html.includes('function downloadBlob(blob, filename, mime)') && html.includes('saveDocument('), 'download uses native saveDocument bridge with anchor fallback');
    assert(html.includes("runBusyTask(L('암호화 키 생성 중…', 'Generating encryption key…'), function () { return createVaultFromPattern(patternStr); })"), 'setup wraps single createVaultFromPattern with spinner+yield');
    assert(html.includes("runBusyTask(L('잠금 해제 키 확인 중…', 'Verifying unlock key…'), function () { return tryUnlockSecret(patternStr, 'pattern'); })"), 'pattern unlock wraps tryUnlockSecret with spinner+yield');
    assert(html.includes("runBusyTask(L('새 패턴 키 생성 중…', 'Generating new pattern key…'), function () { return registerPattern(str); })"), 'pattern change wraps registerPattern with spinner+yield');
    assert(!html.includes("tryUnlockSecret(code, 'recovery')") && !html.includes("tryUnlockSecret(pin, 'recovery')"), 'no recovery-type unlock call remains');
    assert(!html.includes("wantType === 'recovery'"), 'no recovery unlock path');
    assert(html.includes("tryUnlockSecret(patternStr, 'pattern')"), 'pattern unlock matches pattern-type headers only');
    assert(html.includes("tryUnlockSecret(pin, 'pin')"), 'legacy PIN fallback matches pin-type headers only');

    // 제로-지식 저장 위생
    assert(!/localStorage\.setItem\([^)]*patternStr/.test(html), 'pattern string is never passed to localStorage.setItem');
    assert(!/localStorage\.setItem\([^)]*state\.lockPin/.test(html), 'lock PIN is never passed to localStorage.setItem');
    assert(!/recordIntrusion\([^)]*patternStr/.test(html), 'intrusion log never receives the pattern string');
    assert(!/localStorage\.setItem\([^)]*pepper/i.test(html), 'pepper is never written to localStorage by JS');
    assert(html.includes('crypto.getRandomValues') && html.includes('crypto.subtle'), 'WebCrypto only (no custom crypto)');
    assertEq((html.match(/innerHTML/g) || []).length, 0, 'no innerHTML usage');
    const lsConsts = html.match(/var LS_[A-Z]+ = 'av_[a-z]+';/g) || [];
    assertEq(new Set(lsConsts).size, 10, 'storage key constants: headers/guard/intr/opt/ptn/trig/ui/pro/trial/lang');
    assert(html.includes("var LS_TRIAL = 'av_trial'"), 'LS_TRIAL = av_trial (v1.0.6 tryout state key)');
    assert(html.includes("var LS_LANG = 'av_lang'"), 'LS_LANG = av_lang (v1.0.7 UI language key, non-secret)');
    // v1.0.7 i18n 정적 요건
    assert(html.includes("function detectLang()") && html.includes("function changeLanguage(lang)") && html.includes("function applyStaticI18n()"), 'v1.0.7 i18n helpers present');
    assert(html.includes("Zero Internet. Zero Ads. Just Your Vault.") && html.includes('인터넷 0개. 광고 0개. 오직 나만의 금고.'), 'global slogan present in EN and KO');
    assert(html.includes('Zero Internet Permission') && html.includes('Android Keystore Binding') && html.includes('PBKDF2-SHA256 (600,000 rounds)') && html.includes('AES-256-GCM Chunk Streaming') && html.includes('No Recovery Code — Pattern Only'), 'privacy-community English security terms present');
    assert(html.includes('id="setupLangSwitch"') && html.includes('id="lockLangSwitch"') && html.includes("id: 'langKoBtn'"), 'KO|EN toggles on setup/lock + security tab language row');
    assert(html.includes('document.documentElement.lang = LANG'), 'documentElement.lang synced to chosen language');
    // 스피너/yield 유지
    const yfp = (html.match(/function yieldForPaint\(\)[\s\S]*?\n  \}/) || [''])[0];
    assert(yfp.indexOf('requestAnimationFrame(function () {') >= 0 && yfp.indexOf('setTimeout(function () { clearTimeout(guard); finish(); }, 30)') > yfp.indexOf('requestAnimationFrame(function () {'), 'yieldForPaint: requestAnimationFrame -> setTimeout(30)');
    assert(html.includes('id="busyOverlay"') && html.includes('PBKDF2-SHA256 · 600,000회 · AES-256-GCM'), 'loading spinner subtext shows 600,000');
  });

  /* ---------- 13. 브랜드·로고·금고 문 에셋 유지 ---------- */
  await test('13. LockOn(락온) v1.0.7 브랜드·로고·금고 문 에셋 유지: 워드마크·아이콘·스플래시·mp4·애니메이션 WebP·스크림/스피너 CSS', async () => {
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    assert(html.includes('<title>락온</title>'), 'page title = 락온');
    assert(!html.includes('VAULTON') && !html.includes('볼튼'), 'no leftover VAULTON wording');
    assert(!/AEGIS VAULT/.test(html.replace("var MAGIC = 'AEGIS_VAULT_V1';", '')), 'AEGIS VAULT brand removed except internal MAGIC');
    assert(html.includes("var MAGIC = 'AEGIS_VAULT_V1';"), 'internal MAGIC kept for legacy compatibility');
    assert(html.includes('<div class="brand-name">LockOn</div>'), 'vault header wordmark LockOn');
    assert((html.match(/class="brand-top-name">LockOn</g) || []).length >= 2, 'setup/lock brand wordmark LockOn (reveal screen removed)');
    assert(html.includes('락온 · ZERO-KNOWLEDGE VAULT'), 'Korean sub-wordmark 락온');
    assert(html.includes('락온 · Zero-Knowledge Vault v1.0.7'), 'vault header version v1.0.7');
    assert(html.includes('<meta name="app-version" content="1.0.7">') && html.includes("var APP_VERSION = '1.0.7'"), 'version 1.0.7 meta/const');
    assert(html.includes('src="lockon-logo.png"'), 'brand logo image used in UI');
    assert(html.includes('aria-label="LockOn 금고"'), 'vault aria-label LockOn');
    const strings = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values/strings.xml'), 'utf8');
    assert(strings.includes('<string name="app_name">락온</string>') && strings.includes('<string name="title_activity_main">락온</string>'), 'Android launcher/app label = 락온');
    const capCfg = JSON.parse(fs.readFileSync(path.join(PROJECT, 'capacitor.config.json'), 'utf8'));
    assertEq(capCfg.appName, '락온', 'capacitor appName 락온');
    assertEq(capCfg.appId, 'com.aegisvault.app', 'package id untouched (com.aegisvault.app)');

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
        assert(Buffer.compare(buf, oldBuf) !== 0, rel + ' keeps LockOn artwork');
      }
    }
    for (const rel of ['android/app/src/main/res/drawable-port-xxxhdpi/splash.png', 'android/app/src/main/res/drawable-land-xxhdpi/splash.png', 'android/app/src/main/res/drawable/splash.png']) {
      const buf = fs.readFileSync(path.join(PROJECT, rel));
      const oldBuf = cp.execSync('git -C ' + PROJECT + ' show d3b5bde:' + rel, { maxBuffer: 8 * 1024 * 1024 });
      assert(Buffer.compare(buf, oldBuf) !== 0, rel + ' keeps LockOn splash');
    }

    const www = path.join(PROJECT, 'www');
    const logoBuf = fs.readFileSync(path.join(www, 'lockon-logo.png'));
    const logoSz = pngSize(logoBuf);
    assertEq(logoSz.width, 384, 'www/lockon-logo.png width 384');
    assertEq(logoSz.height, 384, 'www/lockon-logo.png height 384');
    assertEq(logoSz.colorType, 6, 'www/lockon-logo.png RGBA (circular badge)');
    const closedBuf = fs.readFileSync(path.join(www, 'vault-door-closed.png'));
    const closedSz = pngSize(closedBuf);
    assertEq(closedSz.width, 756, 'vault-door-closed.png width 756');
    assertEq(closedSz.height, 1344, 'vault-door-closed.png height 1344');
    const webpBuf = fs.readFileSync(path.join(www, 'vault-door-open-anim.webp'));
    assert(webpBuf.slice(0, 4).toString() === 'RIFF' && webpBuf.slice(8, 12).toString() === 'WEBP', 'animated WebP RIFF/WEBP header');
    assert(webpBuf.includes(Buffer.from('ANIM')) && webpBuf.includes(Buffer.from('ANMF')), 'animated WebP has ANIM/ANMF animation chunks');
    const mp4Buf = fs.readFileSync(path.join(www, 'vault-door-open.mp4'));
    assert(mp4Buf.includes(Buffer.from('avc1')) && mp4Buf.includes(Buffer.from('mp4a')), 'mp4 contains H.264 (avc1) + AAC (mp4a)');
    const ftypSize = mp4Buf.readUInt32BE(0);
    assert(mp4Buf.slice(4, 8).toString() === 'ftyp' && mp4Buf.slice(ftypSize + 4, ftypSize + 8).toString() === 'moov', 'mp4 faststart: ftyp -> moov box order');

    assert(/\.lock-screen\s*\{[^}]*url\("vault-door-closed\.png"\)/.test(html), 'lock/setup screens use vault-door-closed.png background');
    const lockCss = (html.match(/\.lock-screen\s*\{([^}]*)\}/) || ['', ''])[1];
    assert(/linear-gradient\(180deg, rgba\(5, 8, 13, \.[\d]+\)/.test(lockCss), 'dark translucent scrim over closed door');
    const canvasCss = (html.match(/\.pattern-canvas\s*\{([^}]*)\}/) || ['', ''])[1];
    assert(/rgba\(8, 12, 20, \.7\d\)/.test(canvasCss) && /backdrop-filter: blur\(/.test(canvasCss), 'pattern pad has dark translucent glass + blur');
    assert(html.includes('.busy-ring') && html.includes('@keyframes busySpin') && html.includes('id="busyOverlay"') && html.includes('id="busyRing"'), 'gold spinner UI present');
    assert(/\.busy-ring\s*\{[^}]*border-top-color: #e5c07b/.test(html), 'spinner ring is gold');
    assert(html.includes('id="doorOverlay"') && html.includes('id="doorVideo"') && html.includes('id="doorFallbackImg"'), 'door overlay elements present');
    assert(/<video id="doorVideo"[^>]*src="vault-door-open\.mp4"[^>]*playsinline[^>]*preload="auto"/.test(html), 'doorVideo has src, playsinline, preload=auto');
    // v1.0.6: 금고 문 영상 화면의 건너뛰기 버튼 완전 제거(광고처럼 보인다는 지시) — 오버레이 안에 버튼 0개, 문구·CSS·id 잔재 0
    const doorBlock = (html.match(/<div id="doorOverlay"[\s\S]*?<\/div>\s*\n/) || [''])[0];
    assert(doorBlock.length > 0 && !/<button/i.test(doorBlock), 'door overlay contains no button (skip button removed)');
    assert(!html.includes('doorSkipBtn') && !html.includes('door-skip') && !html.includes('건너뛰기'), 'skip button id/CSS/label fully removed from source');
    assert(html.includes('src="vault-door-open-anim.webp"'), 'WebP fallback image element');
    assert(html.includes('canPlayType') && html.includes('doorCanUseVideo'), 'video capability detection with WebP fallback');
  });

  /* ---------- 14. 600,000회 단일 파생 · 스피너 · yield ---------- */
  await test('14. v1.0.4 KDF 실행: PBKDF2 600,000회 단일 파생, 골드 스피너+경과 시간, rAF→setTimeout(30ms) 양보 (생성·해제·오답·패턴 변경)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    const subtleObj = app.window.crypto.subtle;
    const origDerive = subtleObj.deriveKey.bind(subtleObj);
    let delayMs = 420, inFlight = 0, maxInFlight = 0, deriveCalls = 0;
    const seenIterations = [];
    subtleObj.deriveKey = function (alg, base, derived, extractable, usage) {
      if (alg && alg.name === 'PBKDF2') {
        deriveCalls++; inFlight++; maxInFlight = Math.max(maxInFlight, inFlight);
        seenIterations.push(alg.iterations);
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
      assert(app.byId('busySub').textContent.includes('600,000'), 'spinner subtext shows PBKDF2 600,000');
      assert(rafCalls >= 1, 'requestAnimationFrame called to yield for paint before WebCrypto');
      await sleep(300);
      assert(app.isVisible('busyOverlay'), 'spinner stays visible while PBKDF2 delayed');
      const elapsedText = app.byId('busyText').textContent;
      assert(/^암호화 키 생성 중… (?!0\.0s)\d+\.\ds$/.test(elapsedText), 'elapsed counter advances during PBKDF2 (got ' + elapsedText + ')');
      await waitFor(() => app.isVisible('vaultScreen'), 25000, 'vault visible after 600,000 setup');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after setup completes');
      assert(timeoutLog.includes(30), 'setTimeout(..., 30) paint yield used');
      assertEq(deriveCalls, 1, 'exactly 1 PBKDF2 derivation for setup (single pattern header, no recovery)');
      assertEq(maxInFlight, 1, 'single derivation runs alone (max in-flight = 1)');
      assertEq(seenIterations[0], 600000, 'setup PBKDF2 iterations = 600,000');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');

      // 잠금 해제 스피너 + yield + 600,000회
      delayMs = 260;
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen');
      rafCalls = 0;
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on pattern unlock');
      assert(app.byId('busyText').textContent.startsWith('잠금 해제 키 확인 중… 0.0s'), 'unlock spinner label');
      await waitFor(() => app.isVisible('vaultScreen'), 15000, 'vault after pattern unlock');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after pattern unlock');
      assert(rafCalls >= 1, 'requestAnimationFrame used on unlock');
      assertEq(deriveCalls, 2, 'one more PBKDF2 derivation for unlock');
      assertEq(seenIterations[1], 600000, 'unlock PBKDF2 iterations = 600,000');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');

      // 잘못된 패턴: 스피너 표시 후 해제 + 실패 처리
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen 2');
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on wrong pattern attempt');
      await waitFor(() => guardOf(app).fails === 1, 12000, 'wrong pattern processed');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after wrong pattern');
      assert(app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 'wrong pattern message shown');
      assertEq(seenIterations[2], 600000, 'wrong attempt PBKDF2 iterations = 600,000');

      // 패턴 변경 스피너
      delayMs = 180;
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for change test');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 3');
      app.switchTab('security');
      await waitFor(() => app.byId('patternChangeBtn'), 4000, 'security tab');
      app.clickEl(app.byId('patternChangeBtn'));
      await waitFor(() => app.byId('patternSetupPad'), 3000, 'pattern change pad');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      await waitFor(() => app.byId('patternSetupMsg').textContent.includes('한 번 더'), 3000, 'pattern change confirm');
      app.drawPattern(PAT2, { canvas: app.byId('patternSetupPad') });
      assert(app.isVisible('busyOverlay'), 'spinner visible immediately on pattern change');
      assert(app.byId('busyText').textContent.startsWith('새 패턴 키 생성 중… 0.0s'), 'pattern change spinner label');
      await waitFor(() => app.byId('patternChangeBtn'), 20000, 'pattern changed');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after pattern change');
      assert(seenIterations.slice(3).every(n => n === 600000), 'pattern change derivations all use 600,000 iterations');
      assertEq(app.errors.length, 0, 'no runtime errors in spinner/KDF test');
    } finally {
      try { delete subtleObj.deriveKey; } catch (e) {}
      app.cleanup();
    }
  });

  /* ---------- 14b. 생성 예외 안전 해제 ---------- */
  await test('14b. 금고 생성 중 예외(단일 PBKDF2 실패) 시 스피너·setupBusy·패드 잠금 안전 해제 후 재시도 성공', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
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
      failNext = 1; // v1.0.4: 단일 파생 실패
      app.drawPattern(PAT, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupMsg').textContent.includes('금고 생성 중 오류'), 12000, 'setup error message');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after failure');
      assert(!app.byId('setupPad').classList.contains('disabled'), 'setup pad re-enabled after failure');
      assert(app.isVisible('setupScreen') && !app.isVisible('vaultScreen'), 'stays on setup screen after failure');
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'setup title reset after failure');
      assertEq(app.window.localStorage.getItem('av_hdrs'), null, 'no headers saved on failed creation');
      failNext = 0;
      const ret = await app.setupVault(PAT);
      assertEq(ret, null, 'retry after failure succeeds (v1.0.4, no recovery code)');
      assert(!app.isVisible('busyOverlay'), 'spinner hidden after successful retry');
      assertEq(app.errors.length, 0, 'no runtime errors in failure-safety test');
    } finally {
      try { delete subtleObj.deriveKey; } catch (e) {}
      app.cleanup();
    }
  });

  /* ---------- 15a. 금고 문 열림 영상 ---------- */
  await test('15a. v1.0.4 금고 문 열림 영상: 설정 완료·패턴 해제 시 재생, ended/skip, 소리 막힘 muted 재시도, WebP 폴백 자동 전환, 잠금 시 즉시 정리', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      assert(html.includes('var DOOR_MAX_MS = 5800'), 'DOOR_MAX_MS safe timer constant 5800ms');
      assert(!app.isVisible('doorOverlay'), 'door overlay hidden initially');
      await app.setupVault(PAT);
      assert(app.isVisible('vaultScreen'), 'vault screen shown behind door overlay after setup');
      assert(app.isVisible('doorOverlay'), 'door overlay starts right after setup completes');
      // jsdom: canPlayType() === '' → WebP 애니메이션 폴백 자동 선택
      assert(app.isVisible('doorFallbackImg') && !app.isVisible('doorVideo'), 'WebP animation fallback used where <video> cannot play mp4');
      assertEq(app.byId('doorFallbackImg').getAttribute('src'), 'vault-door-open-anim.webp', 'fallback img src = vault-door-open-anim.webp');
      assert(app.byId('doorOverlay').querySelectorAll('button').length === 0, 'door overlay has no skip/ad-like button (v1.0.6)');
      assert(!html.includes('건너뛰기') && !html.includes('doorSkipBtn'), 'skip button fully removed from DOM and source');
      app.skipDoor(); // 화면 버튼 없음 — Android 하드웨어 뒤로가기(__aegisBack)로 문 영상만 닫기 (테스트 단축)
      await waitFor(() => !app.isVisible('doorOverlay'), 2000, 'door hidden after back close');
      assert(app.isVisible('vaultScreen'), 'vault fully visible after door close');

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
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door hidden after skip 2');

      // --- .mp4 로드 실패(미니앱처럼 mp4 파일이 번들되지 않은 환경) → error 이벤트 시 WebP 폴백 자동 전환 ---
      video.play = function () { return Promise.resolve(); };
      video.muted = false;
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('doorOverlay'), 15000, 'door overlay 2b');
      assert(app.isVisible('doorVideo'), 'video element active before error');
      video.dispatchEvent(new app.window.Event('error'));
      await waitFor(() => app.isVisible('doorFallbackImg') && !app.isVisible('doorVideo'), 3000, 'WebP fallback after video error event');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door hidden after error fallback');

      // --- play() 재시도도 실패 → WebP 폴백 자동 전환 ---
      video.play = function () { return Promise.reject(new Error('NotSupportedError')); };
      video.muted = false;
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('doorOverlay'), 15000, 'door overlay 3');
      await waitFor(() => app.isVisible('doorFallbackImg') && !app.isVisible('doorVideo'), 3000, 'fallback after play() rejects twice');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 2500, 'door hidden after skip 3');

      // --- 잠그면 문 열림 영상 즉시 정리 ---
      await app.lock();
      app.drawPattern(PAT, { canvas: app.byId('patternPad') });
      await waitFor(() => app.isVisible('doorOverlay'), 15000, 'door overlay 4');
      app.clickEl(app.byId('lockBtn'));
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'lock screen after manual lock during door');
      assert(!app.isVisible('doorOverlay'), 'door overlay cancelled on lock');
      assertEq(app.errors.length, 0, 'no runtime errors in door video test');
    } finally { app.cleanup(); }
  });

  /* ---------- 15b. 금고 문 안전 타이머 5.8초 ---------- */
  await test('15b. 금고 문 안전 타이머: ended/건너뛰기 없이 5.8초 후 자동으로 금고 메인 전환 (WebP 5초 애니메이션 폴백)', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      const t0 = Date.now();
      assert(app.isVisible('doorOverlay'), 'door overlay visible right after setup');
      await sleep(3000);
      assert(app.isVisible('doorOverlay'), 'door overlay still visible at 3s');
      await waitFor(() => !app.isVisible('doorOverlay'), 6000, 'door auto-finished by 5.8s safety timer');
      const elapsed = Date.now() - t0;
      assert(elapsed >= 5300 && elapsed <= 8000, 'door auto-closed by ~5.8s safety timer + 0.42s fade (got ' + elapsed + 'ms)');
      assert(app.isVisible('vaultScreen'), 'vault main visible after safety timer');
      assertEq(app.errors.length, 0, 'no runtime errors in door safety timer test');
    } finally { app.cleanup(); }
  });

  /* ---------- 16. v1.0.3 백업(v1) 가져오기 → 자동 마이그레이션 ---------- */
  await test('16. v1.0.3 암호화 백업(.aegisvault v1·310,000회·헤더 2개) 가져오기 → 패턴으로 열기 → 자동 마이그레이션·데이터 복원', async () => {
    const legacyHtml = cp.execSync('git -C ' + PROJECT + ' show b64b775:www/index.html').toString();
    const TITLE = 'v1.0.3 백업 메모';
    const BODY = 'V103_BACKUP_SECRET_16a';
    let backupText;
    {
      const oldApp = bootApp({ html: legacyHtml });
      try {
        await oldApp.setupVault(PAT);
        await oldApp.addNote(TITLE, BODY);
        oldApp.switchTab('security');
        await waitFor(() => oldApp.byId('exportBackupBtn'), 3000, 'legacy export btn');
        const before = oldApp.getDownloads().length;
        oldApp.clickEl(oldApp.byId('exportBackupBtn'));
        await waitFor(() => oldApp.getDownloads().length > before, 5000, 'legacy backup export');
        const dl = oldApp.getDownloads()[oldApp.getDownloads().length - 1];
        backupText = await oldApp.readBlob(oldApp.getBlobForUrl(dl.href));
        const ob = JSON.parse(backupText);
        assertEq(ob.version, 1, 'legacy backup is version 1');
        assertEq(ob.iterations, 310000, 'legacy backup iterations 310,000');
        assertEq(ob.headers.length, 2, 'legacy backup has 2 headers (pattern + recovery)');
      } finally { oldApp.cleanup(); }
    }

    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen for backup import');
      app.clickEl(app.byId('setupRestoreBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'restore picker');
      app.setPickerFile(app.makeFile('aegis-v103.aegisvault', 'application/json', backupText));
      await waitFor(() => app.window.localStorage.getItem('av_hdrs') && JSON.parse(app.window.localStorage.getItem('av_hdrs')).list.length === 2, 8000, 'legacy headers imported');
      await waitFor(() => app.isVisible('lockScreen'), 6000, 'lock screen after legacy import');
      assertEq(await app.unlockWithPattern(PAT), true, 'v1.0.3 backup unlocked with its pattern in v1.0.4');
      app.skipDoor();
      await waitFor(() => app.byId('migrationNoticeOkBtn'), 3000, 'migration notice after importing legacy backup');
      app.clickEl(app.byId('migrationNoticeOkBtn'));
      await waitFor(() => !app.byId('migrationNoticeOkBtn'), 2000, 'notice closed');
      const hdrs = headersOf(app);
      assertEq(hdrs.length, 1, 'legacy backup becomes single pattern header after first unlock');
      assertEq(hdrs[0].it, 600000, 'migrated backup header 600,000 iterations');
      assertEq(hdrs[0].binding, 'keystore-hmac-sha256-v1', 'migrated backup header device-bound');
      assert(app.byId('vaultMain').textContent.includes(TITLE), 'legacy backup note restored & decrypted');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailCloseBtn'), 3000, 'restored note detail');
      assertEq(app.document.querySelector('.detail-body').textContent, BODY, 'legacy backup note body intact');
      app.clickEl(app.byId('detailCloseBtn'));
      assertEq(app.errors.length, 0, 'no runtime errors in legacy backup import test');
    } finally { app.cleanup(); }
  });

  /* ---------- 17. SAF 파일 저장 브리지 + 자동 재잠금 예외 ---------- */
  await test('17. SAF 파일 저장 브리지: 파일·사진·백업 저장 payload, 저장 창 중 자동 재잠금 예외·귀환 후 재잠금, 취소/실패 처리, 브리지 없는 환경 anchor 폴백', async () => {
    // (a) 브리지 있음: 파일 다운로드 + 저장 창 중 자동 잠금 예외 + 귀환 후 잠금
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      const fileContent = 'SAVE_ME_CONTENT_12345';
      await app.addFile(app.makeFile('my-doc.txt', 'text/plain', fileContent));
      await app.addPhoto(app.makeFile('pic.png', 'image/png', makeTinyPng()));
      app.switchTab('files');
      await waitFor(() => app.document.querySelectorAll('.item-card').length === 1, 3000, 'file list');
      app.clickEl(app.document.querySelector('.item-card'));
      await waitFor(() => app.byId('detailDownloadBtn'), 3000, 'file detail');
      app.clickEl(app.byId('detailDownloadBtn'));
      await waitFor(() => nb.calls.save.length === 1, 4000, 'saveDocument called for file');
      const s1 = nb.calls.save[0];
      assertEq(s1.filename, 'my-doc.txt', 'SAF filename = original file name');
      assertEq(s1.mime, 'text/plain', 'SAF mime = text/plain');
      assertEq(Buffer.from(s1.base64Data, 'base64').toString('utf8'), fileContent, 'SAF base64 payload = decrypted file bytes');
      assert(app.toastText().includes('저장할 위치'), 'toast: choose save location');
      // 저장 창(SAF)이 열린 동안 홈/화면 꺼짐 → 오잠금 금지
      app.window.__aegisNativeAutoLock('pause');
      setHidden(app, true);
      assert(app.isVisible('vaultScreen') && !app.isVisible('lockScreen'), 'SAF save window suppresses auto re-lock');
      assert(app.probe().unlocked && app.probe().pendingLockAfterPicker, 'pending lock deferred until save result returns');
      setHidden(app, false);
      assert(app.isVisible('vaultScreen'), 'still unlocked while waiting for save result');
      // 저장 완료 귀환 → 토스트 + 지연된 재잠금
      app.window.__aegisSaveFileResult('ok');
      await waitFor(() => app.isVisible('lockScreen'), 3000, 'locks after returning from SAF save');
      assert(app.toastText().includes('저장했습니다'), 'save success toast shown');
      assert(!app.probe().unlocked && app.probe().dekNull, 'DEK wiped after save-return re-lock');

      // (b) 사진 다운로드 + 취소는 잠그지 않음
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock after save-return lock');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      app.switchTab('photos');
      await waitFor(() => app.document.querySelectorAll('.photo-thumb').length === 1, 3000, 'photo grid');
      app.clickEl(app.document.querySelector('.photo-thumb'));
      await waitFor(() => app.byId('detailDownloadBtn'), 3000, 'photo detail');
      app.clickEl(app.byId('detailDownloadBtn'));
      await waitFor(() => nb.calls.save.length === 2, 4000, 'saveDocument called for photo');
      const s2 = nb.calls.save[1];
      assertEq(s2.filename, 'pic.png', 'photo SAF filename');
      assertEq(s2.mime, 'image/png', 'photo SAF mime');
      assertEq(Buffer.compare(Buffer.from(s2.base64Data, 'base64'), makeTinyPng()), 0, 'photo SAF payload = decrypted png bytes');
      app.window.__aegisSaveFileResult('cancelled');
      assert(app.toastText().includes('취소'), 'save cancelled toast shown');
      await sleep(250);
      assert(app.probe().unlocked, 'cancel without backgrounding keeps vault unlocked');
      assertEq(app.errors.length, 0, 'no runtime errors in SAF save test');
    } finally { app.cleanup(); }

    // (c) 브리지 저장 실패 반환 → 오류 토스트, 금고 유지
    const nbFail = makeNativeBridge(PEPPER, { saveReturn: 'error' });
    const failApp = bootApp({ nativeBridge: nbFail.bridge });
    try {
      await failApp.setupVault(PAT);
      failApp.skipDoor();
      await waitFor(() => !failApp.isVisible('doorOverlay'), 3000, 'door skipped (save fail)');
      await failApp.addFile(failApp.makeFile('x.txt', 'text/plain', 'XX'));
      failApp.switchTab('files');
      await waitFor(() => failApp.document.querySelectorAll('.item-card').length === 1, 3000, 'file list (save fail)');
      failApp.clickEl(failApp.document.querySelector('.item-card'));
      await waitFor(() => failApp.byId('detailDownloadBtn'), 3000, 'detail (save fail)');
      failApp.clickEl(failApp.byId('detailDownloadBtn'));
      await waitFor(() => failApp.toastText().includes('다운로드에 실패'), 3000, 'save error toast');
      assert(failApp.probe().unlocked, 'vault stays unlocked after save failure');
      assertEq(nbFail.calls.save.length, 1, 'saveDocument was attempted once');
      assertEq(failApp.errors.length, 0, 'no runtime errors in save-failure app');
    } finally { failApp.cleanup(); }

    // (d) 브리지 없는 환경(미니앱/브라우저): <a download> 폴백
    const anchorApp = bootApp();
    try {
      await anchorApp.setupVault(PAT);
      anchorApp.skipDoor();
      await waitFor(() => !anchorApp.isVisible('doorOverlay'), 3000, 'door skipped (anchor)');
      await anchorApp.addFile(anchorApp.makeFile('plain.txt', 'text/plain', 'ANCHOR_FALLBACK_DATA'));
      anchorApp.switchTab('files');
      await waitFor(() => anchorApp.document.querySelectorAll('.item-card').length === 1, 3000, 'file list (anchor)');
      anchorApp.clickEl(anchorApp.document.querySelector('.item-card'));
      await waitFor(() => anchorApp.byId('detailDownloadBtn'), 3000, 'detail (anchor)');
      anchorApp.clickEl(anchorApp.byId('detailDownloadBtn'));
      await anchorApp.waitFor(() => anchorApp.getDownloads().length === 1, 3000, 'anchor download fallback fired');
      const dl = anchorApp.getDownloads()[0];
      assertEq(dl.download, 'plain.txt', 'anchor fallback download filename');
      const blob = anchorApp.getBlobForUrl(dl.href);
      assert(!!blob, 'anchor fallback blob created');
      assertEq(await anchorApp.readBlob(blob), 'ANCHOR_FALLBACK_DATA', 'anchor fallback content = decrypted file');
      assert(anchorApp.toastText().includes('내려받기'), 'anchor fallback toast shown');
      assertEq(anchorApp.errors.length, 0, 'no runtime errors in anchor fallback app');
    } finally { anchorApp.cleanup(); }
  });

  /* ============================================================ */
  /* ---------- v1.0.5: 대용량 영상 스트리밍 암호화 · 금고 내 재생 · 무료 100MB 한도 ---------- */
  const hexId = (ch) => String(ch).repeat(32);

  async function openVaultFresh(app) {
    await app.setupVault(PAT);
    app.skipDoor();
    await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
  }
  async function nativeAddBlob(app, nb, o) {
    const kind = o.kind || 'video';
    app.switchTab(kind === 'video' ? 'videos' : 'files');
    await waitFor(() => app.byId(kind === 'video' ? 'fabBtn' : 'fabLargeBtn'), 3000, 'blob fab ' + kind);
    const beforeItems = app.probe().itemCount;
    const beforeCalls = nb.calls.blobImport.length;
    app.clickEl(app.byId(kind === 'video' ? 'fabBtn' : 'fabLargeBtn'));
    await waitFor(() => nb.calls.blobImport.length === beforeCalls + 1, 3000, 'pickImportBlob called');
    app.window.__aegisBlobImportResult({
      status: 'ok', kind: kind, blobId: o.blobId, name: o.name,
      mime: o.mime || (kind === 'video' ? 'video/mp4' : 'application/octet-stream'), size: o.size
    });
    await waitFor(() => app.probe().itemCount === beforeItems + 1 && !app.isVisible('busyOverlay'), 5000, 'blob item saved');
  }

  /* ---------- 18. VaultBlobCipher JVM 실측 ---------- */
  await test('18. VaultBlobCipher JVM 실측: 대용량 멀티 청크(5MB+123)·Range 임의 오프셋 206 슬라이스·잘못된 키·변조 청크 태그·용량 한도', async () => {
    const javaHome = '/workspace/.toolchain/jdk';
    const outDir = '/workspace/tmp/lktest';
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.mkdirSync(outDir, { recursive: true });
    const envJ = Object.assign({}, process.env, { JAVA_HOME: javaHome, PATH: javaHome + '/bin:' + process.env.PATH });
    const cipherSrc = path.join(PROJECT, 'android/app/src/main/java/com/aegisvault/app/VaultBlobCipher.java');
    const testSrc = path.join(PROJECT, 'tests/java/VaultBlobCipherTest.java');
    assert(fs.existsSync(cipherSrc), 'VaultBlobCipher.java exists');
    assert(fs.existsSync(testSrc), 'VaultBlobCipherTest.java exists');
    const comp = cp.spawnSync(path.join(javaHome, 'bin/javac'), ['-d', outDir, cipherSrc, testSrc], { env: envJ, encoding: 'utf8' });
    assertEq(comp.status, 0, 'javac compiles VaultBlobCipher + JVM test (pure Java, no Android)');
    const run = cp.spawnSync(path.join(javaHome, 'bin/java'), ['-cp', outDir, 'VaultBlobCipherTest'], { env: envJ, encoding: 'utf8', timeout: 120000 });
    const out = String(run.stdout || '') + String(run.stderr || '');
    assertEq(run.status, 0, 'VaultBlobCipherTest JVM exit code 0');
    const m = out.match(/VaultBlobCipher JVM: (\d+) passed, (\d+) failed/);
    assert(!!m, 'JVM summary line present');
    if (m) {
      assertEq(Number(m[2]), 0, 'JVM failures = 0');
      assert(Number(m[1]) >= 33, 'JVM assertions >= 33 (got ' + m[1] + ')');
    }
    assert(out.includes('PASS | full decrypt roundtrip equals original 5MB+123'), 'JVM: 5MB+123 multi-chunk roundtrip verified');
    assert(out.includes('PASS | random-access Range decrypt slices match'), 'JVM: random-access Range(206 slice) decrypt verified');
    assert(out.includes('PASS | wrong key rejected'), 'JVM: wrong key rejected');
    assert(out.includes('PASS | tampered ciphertext/tag in chunk 2 fails auth'), 'JVM: tampered chunk tag fails');
    assert(out.includes('PASS | plaintext marker bytes are absent from .lck file'), 'JVM: no plaintext bytes in .lck');
    assert(out.includes('PASS | quota exceeded stops streaming at limit'), 'JVM: quota limit abort verified');
    const saved = path.join(PROJECT, 'tests/vaultblobcipher-jvm.txt');
    assert(fs.existsSync(saved), 'tests/vaultblobcipher-jvm.txt recorded');
    assert(fs.readFileSync(saved, 'utf8').includes('0 failed'), 'saved JVM log shows 0 failed');
  });

  /* ---------- 19. v1.0.5 Android 정적 검사 ---------- */
  await test('19. v1.0.7 Android/JS 정적 검사: VaultBlobCipher·LockOnBlobStore·lockon.local·206 Range·세션 키 0 초기화·영상 탭·QUOTA_CONFIG(trial)·i18n', async () => {
    const javaDir = path.join(PROJECT, 'android/app/src/main/java/com/aegisvault/app');
    const cipher = fs.readFileSync(path.join(javaDir, 'VaultBlobCipher.java'), 'utf8');
    const store = fs.readFileSync(path.join(javaDir, 'LockOnBlobStore.java'), 'utf8');
    const client = fs.readFileSync(path.join(javaDir, 'LockOnWebViewClient.java'), 'utf8');
    const mainJava = fs.readFileSync(path.join(javaDir, 'MainActivity.java'), 'utf8');
    const html = fs.readFileSync(HTML_PATH, 'utf8');
    // VaultBlobCipher (순수 Java)
    assert(!/import\s+android\./.test(cipher), 'VaultBlobCipher is pure Java (no android imports)');
    assert(cipher.includes("MAGIC = { 'L', 'K', 'B', '1' }"), 'VaultBlobCipher magic LKB1');
    assert(cipher.includes('DEFAULT_CHUNK_SIZE = 1024 * 1024'), 'VaultBlobCipher 1MB chunk');
    assert(cipher.includes('AES/GCM/NoPadding') && cipher.includes('GCMParameterSpec'), 'VaultBlobCipher AES-GCM');
    assert(cipher.includes('chunkNonce(') && cipher.includes('chunkAad('), 'per-chunk nonce + AAD');
    assert(cipher.includes('decryptRange(') && cipher.includes('decryptChunk(') && cipher.includes('decryptToStream('), 'chunk/range/stream decrypt');
    assert(cipher.includes('QuotaExceededException') && cipher.includes('CorruptBlobException'), 'quota + corruption exceptions');
    // LockOnBlobStore
    assert(store.includes('VIRTUAL_HOST = "lockon.local"'), 'virtual host lockon.local');
    assert(store.includes('DIR_NAME = "vault_blobs"') && store.includes('getFilesDir()'), 'blob dir under getFilesDir()/vault_blobs');
    assert(store.includes('"{id}.lck"'.replace('{id}', '')) || store.includes('.lck"'), '.lck file naming');
    assert(store.includes('Intent.ACTION_OPEN_DOCUMENT') && store.includes('Intent.ACTION_CREATE_DOCUMENT'), 'SAF open/create document intents');
    assert(store.includes('openInputStream(uri)') && store.includes('openOutputStream(uri)'), 'streaming via ContentResolver input/output streams');
    assert(store.includes('parseRange(') && store.includes('206') && store.includes('Partial Content') && store.includes('Content-Range'), 'HTTP Range 206 parsing + Content-Range');
    assert(store.includes('403') && store.includes('Forbidden'), '403 Forbidden when session locked');
    assert(store.includes('Arrays.fill(key, (byte) 0)') && store.includes('Arrays.fill(sessionKey, (byte) 0)'), 'session key zeroized with Arrays.fill');
    assert(store.includes('new StatFs('), 'device free space via StatFs');
    assert(store.includes("notifyJs(\"__aegisBlobProgress\"") && store.includes("notifyJs(\"__aegisBlobImportResult\"") && store.includes("notifyJs(\"__aegisBlobExportResult\""), 'progress/import/export JS callbacks');
    assert(store.includes('setSuppressAutoLock(true)'), 'auto-lock suppressed while picker/SAT intent open');
    assert(store.includes('kind:') || store.includes('VaultBlobCipher.DEFAULT_CHUNK_SIZE'), 'uses VaultBlobCipher 1MB chunk size');
    // WebView에서 VIDEO Range 요청을 가로챈다
    assert(client.includes('extends BridgeWebViewClient') && client.includes('blobStore.interceptRequest(request)'), 'LockOnWebViewClient intercepts lockon.local before Capacitor local server');
    assert(mainJava.includes('bridge.setWebViewClient(new LockOnWebViewClient(bridge, blobStore))'), 'MainActivity installs LockOnWebViewClient');
    assert(mainJava.includes('installBlobStore()'), 'MainActivity installs blob store');
    assert(/@JavascriptInterface\s+public boolean setSessionKey\(String base64Key\)/.test(mainJava), 'bridge exposes setSessionKey(base64)');
    assert(/@JavascriptInterface\s+public void lockSession\(\)/.test(mainJava), 'bridge exposes lockSession()');
    assert(mainJava.includes('public String pickImportBlob(String kind, long maxBytes)') && mainJava.includes('public String exportBlob(String blobId, String filename, String mime)'), 'bridge exposes pickImportBlob + exportBlob');
    assert(mainJava.includes('public String deleteBlob(String blobId)') && mainJava.includes('public String getStorageInfo()') && mainJava.includes('public String wipeBlobs()'), 'bridge exposes deleteBlob + getStorageInfo + wipeBlobs');
    assert(/public void onPause\(\)[\s\S]{0,220}lockSession\(\)[\s\S]{0,120}notifyJsAutoLock\("pause"\)/.test(mainJava), 'onPause zeroes session key before JS auto-lock');
    assert(/public void onStop\(\)[\s\S]{0,220}lockSession\(\)[\s\S]{0,120}notifyJsAutoLock\("stop"\)/.test(mainJava), 'onStop zeroes session key before JS auto-lock');
    assert(mainJava.includes('blobStore.onActivityResult(requestCode, resultCode, data)'), 'blob import/export results routed to blobStore');
    const manifest = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/AndroidManifest.xml'), 'utf8');
    assert(!manifest.includes('android.permission.') && !/<uses-permission/.test(manifest), 'Manifest still declares zero system permissions (no INTERNET)');
    // JS/HTML
    assert(html.includes('data-tab="videos"') && html.includes('>영상</button>'), 'videos tab button present');
    assert(html.includes("media-src 'self' data: blob: https://lockon.local"), 'CSP media-src allows only local virtual host lockon.local');
    assert(html.includes("var BLOB_HOST = 'https://lockon.local'"), 'JS BLOB_HOST = https://lockon.local');
    assert(html.includes("var MAX_SMALL_VIDEO_BYTES = 15 * 1024 * 1024"), 'browser fallback small-video cap 15MB');
    assert(html.includes("mode: 'trial'") && html.includes('trialDays: 30') && html.includes('trialWarnDays: 7') && html.includes('weeklyDays: 7'), 'QUOTA_CONFIG v1.0.6 trial line (mode trial, trialDays 30, warn 7, weekly 7)');
    assert(html.includes("weeklyPriceKo: '₩3,900'") && html.includes("weeklyPriceUs: '$2.99'") && html.includes("weeklyPriceLabel: '₩3,900 ($2.99)'"), 'weekly pass price ₩3,900 ($2.99)');
    assert(html.includes("lifetimePriceKo: '₩29,900'") && html.includes("lifetimePriceUs: '$33'") && html.includes("lifetimePriceLabel: '₩29,900 ($33 글로벌 기준)'"), 'lifetime price ₩29,900 ($33)');
    assert(html.includes('weeklySavingNote: \'주간권 약 7.7회 가격\''), 'lifetime compares to ~7.7 weekly passes');
    assert(html.includes('freeLimitBytes: 100 * 1024 * 1024') && html.includes('warnRatio: 0.8') && html.includes("proPriceLabel: '₩9,900 ~ ₩12,900 (1회)'"), 'v1.0.5 quota mode constants kept for compatibility');
    assert(html.includes('function trialStatus()') && html.includes('function passState()') && html.includes('function ensureQuotaForSize(') && html.includes('function gateNewAdd()') && html.includes('function openPassModal(') && html.includes('function renderBillingBanner('), 'v1.0.6 trial/pass helpers present');
    assert(html.includes('function quotaState()') && html.includes('function openProModal('), 'v1.0.5 quota helpers still present (compat)');
    assert(html.includes('function loadTrial()') && html.includes('function saveTrial(startAt)') && html.includes('function ensureTrialStarted()') && html.includes('function loadPro()') && html.includes('function savePass(plan)'), 'av_trial / av_pro module helpers');
    assert(html.includes('billingNotice:') && html.includes('체험 종료·패스 만료 후에도 기존 파일 열람·재생·다운로드는 평생 무료입니다. (실제 출시 시 Google Play 결제 검증 연동 예정)'), 'billing notice text present (Play billing verification planned)');
    assert(html.includes('실제 과금 없는 테스트 모드입니다') && html.includes('INTERNET 권한이 없어 결제가 진행되지 않으며') && html.includes('Google Play 결제·영수증 서버 검증으로 체험 시간 우회를 막습니다'), 'test-mode notice + Play receipt verification to block trial-time bypass');
    assert(html.includes("비밀 정보 아님") && html.includes('INTERNET 권한이 없어 실제 결제·서버 검증이 없다'), 'trial/pass state documented as non-secret test-mode state (no server verification without INTERNET)');
    assert(html.includes('window.__aegisBlobProgress') && html.includes('window.__aegisBlobImportResult') && html.includes('window.__aegisBlobExportResult'), 'JS blob callbacks exposed to Android');
    assert(html.includes('function setNativeSessionKey()') && html.includes('function releaseNativeSessionKey()') && html.includes('function stopActiveVideo()'), 'session key + active video cleanup helpers');
    assert(html.includes('function startBlobImport(') && html.includes('function startBlobExport(') && html.includes('function handleSmallVideoFile('), 'native import/export + small video fallback');
    assert(html.includes("pickImportBlob(state.pendingBlobKind, maxBytes)"), 'JS passes maxBytes to native import (0 = device free space in trial mode)');
    assert(html.includes("(QUOTA_CONFIG.mode === 'trial' || isProActive()) ? 0"), 'trial mode passes maxBytes = 0 to native streaming import');
    assert(html.includes('blobKey:') && html.includes('blobKey: bytesToB64(blobKey)'), 'blobKey stored inside encrypted settings record');
  });

  /* ---------- 20. 영상 탭 + 네이티브 스트리밍 흐름 ---------- */
  await test('20. v1.0.5 영상 탭·네이티브 스트리밍 가져오기·금고 내 206 Range 재생(src)·스트리밍 내보내기·잠금 시 video src 해제+세션 키 0 초기화', async () => {
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await openVaultFresh(app);
      // 5개 탭
      const tabs = Array.from(app.document.querySelectorAll('.vault-tab')).map(b => b.getAttribute('data-tab'));
      assertEq(tabs.join(','), 'notes,photos,videos,files,security', '5 vault tabs incl. videos');
      // 세션 키가 blobKey 와 일치하는지 (독립 복호화로 settings.blobKey 확인)
      assert(nb.calls.sessionKey.length >= 1, 'setSessionKey called on unlock');
      const cmap = await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER });
      const settingsRec = cmap.decrypted.find(o => o.kind === 'settings');
      assert(!!settingsRec && typeof settingsRec.blobKey === 'string' && Buffer.from(settingsRec.blobKey, 'base64').length === 32, 'encrypted settings holds 32-byte blobKey');
      assertEq(nb.calls.sessionKey[nb.calls.sessionKey.length - 1], settingsRec.blobKey, 'native session key == encrypted settings.blobKey');
      assert(!cmap.decrypted.some(o => o.blobKey && o.kind !== 'settings'), 'blobKey only in settings record');

      // 영상 탭
      app.switchTab('videos');
      await waitFor(() => app.byId('fabBtn'), 3000, 'videos fab');
      assertEq(app.byId('fabBtn').textContent, '+ 영상 추가', 'videos FAB label');
      assert(app.byId('vaultMain').textContent.includes('아직 저장된 영상이 없습니다'), 'videos empty card');
      assert(!app.byId('videoAndroidOnlyBadge'), 'no android-only badge when native blob bridge present');

      // 가져오기
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => nb.calls.blobImport.length === 1, 3000, 'pickImportBlob called');
      assertEq(nb.calls.blobImport[0].kind, 'video', 'pickImportBlob kind video');
      assertEq(nb.calls.blobImport[0].maxBytes, 0, 'maxBytes = 0 in trial mode (device free space limit, no 100MB quota)');
      assert(app.isVisible('busyOverlay'), 'busy overlay shown during streaming encrypt');
      assert(app.toastText().includes('영상을 선택하세요'), 'toast asks to pick a video');
      // 진행률 콜백
      app.window.__aegisBlobProgress({ op: 'import', blobId: hexId('a'), read: 1048576, total: 3145728 });
      assert(app.byId('busyText').textContent.includes('암호화 저장 중… 33%'), 'progress updates busy text with percent (33%)');
      app.window.__aegisBlobProgress(JSON.stringify({ op: 'import', blobId: hexId('a'), read: 3145728, total: 3145728 }));
      assert(app.byId('busyText').textContent.includes('100%'), 'progress accepts JSON string and reaches 100%');
      // 결과
      app.window.__aegisBlobImportResult({ status: 'ok', kind: 'video', blobId: hexId('a'), name: 'clip.mp4', mime: 'video/mp4', size: 3145728 });
      await waitFor(() => app.document.querySelectorAll('.item-card[data-kind="video"]').length === 1 && !app.isVisible('busyOverlay'), 5000, 'video item saved');
      assert(app.toastText().includes('영상을 암호화해 저장했습니다'), 'video saved toast');
      assert(app.byId('fabBtn') && app.isVisible('vaultScreen'), 'stays on videos tab after import');
      // 메타데이터는 암호화되어 저장(평문 파일명 0), 영상 바이트는 IDB에 없음
      const dump = await app.dumpStorage();
      assert(!app.storageSearchText(dump).includes('clip.mp4'), 'video metadata encrypted (filename not in plaintext storage)');
      assertEq(dump.idb.length, 2, 'IDB = settings + video metadata only (2 records, no video bytes)');
      const cmap2 = await cryptoMapForSecret(app, PAT_STR, { pepper: PEPPER });
      const vRec = cmap2.decrypted.find(o => o.kind === 'video');
      assert(!!vRec && vRec.blobId === hexId('a') && vRec.size === 3145728 && vRec.mime === 'video/mp4' && !('dataUrl' in vRec), 'video record: kind/blobId/size/mime, no dataUrl');

      // 상세: 금고 안 인라인 재생
      let pauseCount = 0;
      const origPause = app.window.HTMLMediaElement.prototype.pause;
      app.window.HTMLMediaElement.prototype.pause = function () { pauseCount++; };
      app.clickEl(app.document.querySelector('.item-card[data-kind="video"]'));
      await waitFor(() => app.byId('detailVideo'), 3000, 'video detail');
      const vEl = app.byId('detailVideo');
      const srcAttr = vEl.getAttribute('src') || vEl.src;
      assertEq(srcAttr, 'https://lockon.local/blob/' + hexId('a') + '?mime=video%2Fmp4', 'video src = lockon.local virtual host blob URL (no network)');
      assert(vEl.controls === true && vEl.hasAttribute('playsinline'), 'video has controls + playsinline');
      assert(app.probe().activeVideo, 'probe.activeVideo true while detail open');
      assert(app.byId('detailVideoNote') && app.byId('detailVideoNote').textContent.includes('평문 임시 파일은 만들지 않'), 'detail note explains chunk streaming/no temp plaintext');
      // 스트리밍 내보내기
      app.clickEl(app.byId('detailDownloadBtn'));
      await waitFor(() => nb.calls.blobExport.length === 1, 3000, 'exportBlob called');
      assertEq(nb.calls.blobExport[0].blobId, hexId('a'), 'exportBlob blobId');
      assertEq(nb.calls.blobExport[0].filename, 'clip.mp4', 'exportBlob filename');
      assertEq(nb.calls.blobExport[0].mime, 'video/mp4', 'exportBlob mime');
      assert(app.isVisible('busyOverlay'), 'busy overlay during stream export');
      assert(app.toastText().includes('저장할 위치를 선택하세요'), 'export toast asks location');
      app.window.__aegisBlobExportResult({ status: 'ok' });
      assert(app.toastText().includes('파일을 저장했습니다'), 'export ok toast');
      assert(!app.isVisible('busyOverlay'), 'busy hidden after export');
      // 백그라운드 전환(네이티브 onPause) → 영상 정지·src 제거·세션 키 0
      const lockBefore = nb.calls.lockSession;
      app.window.__aegisNativeAutoLock('pause');
      assert(!app.probe().unlocked && app.probe().blobKeyNull, 'locked: unlocked=false + blobKey zeroized');
      assert(nb.calls.lockSession > lockBefore, 'lockSession() called on background lock');
      assert(!app.probe().activeVideo, 'activeVideo cleared on lock');
      assert(pauseCount >= 1, 'video.pause() called on lock');
      assert(vEl.getAttribute('src') === null, 'video src attribute removed on lock');
      assert(app.byId('vaultMain').children.length === 0, 'decrypted DOM cleared on lock');
      assertEq(app.errors.length, 0, 'no runtime errors in streaming flow');
      app.window.HTMLMediaElement.prototype.pause = origPause;

      // 재해제 → 영상 목록 유지 + 삭제 시 deleteBlob 호출
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock again after background lock');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      app.switchTab('videos');
      await waitFor(() => app.document.querySelectorAll('.item-card[data-kind="video"]').length === 1, 3000, 'video persisted');
      app.clickEl(app.document.querySelector('.item-card[data-kind="video"]'));
      await waitFor(() => app.byId('detailDeleteBtn'), 3000, 'video detail 2');
      app.clickEl(app.byId('detailDeleteBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'delete confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => nb.calls.blobDelete.includes(hexId('a')) && app.document.querySelectorAll('.item-card[data-kind="video"]').length === 0, 4000, 'blob deleted');
      assert(app.toastText().includes('삭제했습니다'), 'delete toast');
      assertEq(app.errors.length, 0, 'no runtime errors after delete');
    } finally { app.cleanup(); }
  });

  /* ---------- 21. v1.0.6 30일 무료 체험 · 이용권 ---------- */
  await test('21. v1.0.6 30일 무료 체험: D-30~D-8 방해 배너 없음 · D-7~D-1 예고 배너 닫기 · 만료 후 새 추가 차단(이용권 모달 ₩3,900 주간 / ₩29,900·$33 평생 추천 · 테스트 모드) + 기존 파일 열람·재생·다운로드·삭제·메모 평생 무료', async () => {
    const MB = 1024 * 1024;
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await openVaultFresh(app);
      // 최초 금고 생성 시 av_trial 기록 (D-30)
      const trialRec = JSON.parse(app.window.localStorage.getItem('av_trial'));
      assert(!!trialRec && Math.abs(Date.now() - trialRec.startAt) < 60000, 'av_trial.startAt recorded at vault creation');
      assertEq(app.probe().billingStatus, 'trial', 'billing status = trial right after creation');
      assertEq(app.probe().trialRemainDays, 30, 'trial remaining days = 30 (D-30)');
      assert(app.probe().canAdd === true, 'canAdd true during trial');

      // D-30~D-8: 체험 중에는 용량 제한 없음 · 방해 배너 없음
      await nativeAddBlob(app, nb, { blobId: hexId('1'), name: 'big150.mp4', size: 150 * MB });
      assertEq(nb.calls.blobImport[0].maxBytes, 0, 'trial: maxBytes 0 (no 100MB quota — device free space limit)');
      assert(!app.byId('billingBanner'), 'D-30: no banner on videos tab');
      app.switchTab('notes');
      assert(!app.byId('billingBanner'), 'D-30: no banner on notes tab');
      // 체험 중에도 메모 추가 가능
      await app.addNote('체험 메모', '체험 기간에는 모든 기능이 제한 없이 동작합니다.');
      assert(app.byId('vaultMain').textContent.includes('체험 메모'), 'note saved during trial');

      // 보안 탭 관리 카드: BILLING · 무료 체험 · 이용권
      app.switchTab('security');
      await waitFor(() => app.byId('billingStatusBadge'), 3000, 'billing badge');
      assert(app.byId('vaultMain').textContent.includes('BILLING · 무료 체험 · 이용권'), 'security card heading BILLING · 무료 체험 · 이용권');
      assertEq(app.byId('billingStatusBadge').textContent, '무료 체험 D-30', 'badge: 무료 체험 D-30');
      assert(app.byId('billingStatusText').textContent.includes('무료 체험 D-30 남음'), 'status text: 무료 체험 D-30 남음');
      assert(app.byId('billingStatusText').textContent.includes('용량 제한 없이'), 'status text explains unlimited during trial');
      assert(app.byId('quotaUsageText').textContent.includes('150.00 MB') && app.byId('quotaUsageText').textContent.includes('사진·영상·파일 1개'), 'security shows encrypted storage usage 150MB (1 item)');
      assert(app.byId('deviceStorageText').textContent.includes('기기 여유 공간'), 'device free space shown (StatFs)');
      const priceText = app.byId('passPriceText').textContent;
      assert(priceText.includes('일주일 패스') && priceText.includes('₩3,900 ($2.99)') && priceText.includes('7일 · 자동결제 없음'), 'price: weekly ₩3,900 ($2.99), 7 days, no auto-renew');
      assert(priceText.includes('평생 이용권') && priceText.includes('₩29,900 ($33 글로벌 기준)') && priceText.includes('주간권 약 7.7회 가격'), 'price: lifetime ₩29,900 ($33), ~7.7 weekly');
      assert(priceText.includes('테스트 모드'), 'price: test mode noted');
      const noticeText = app.byId('billingNoticeText').textContent;
      assert(noticeText.includes('체험 종료·패스 만료 후에도 기존 파일 열람·재생·다운로드는 평생 무료입니다. (실제 출시 시 Google Play 결제 검증 연동 예정)'), 'billing notice: lifetime free existing files + Play billing verification planned');
      // 시뮬레이션 버튼 5종
      for (const id of ['simTrialD5Btn', 'simTrialExpiredBtn', 'simTrialResetBtn', 'simWeeklyBtn', 'simLifetimeBtn']) {
        assert(!!app.byId(id), 'simulation control present: ' + id);
      }

      // D-5 임박 시뮬레이션 → 닫기 가능한 예고 배너
      app.clickEl(app.byId('simTrialD5Btn'));
      await waitFor(() => app.byId('billingStatusBadge') && app.byId('billingStatusBadge').textContent === '무료 체험 D-5', 3000, 'D-5 badge');
      assertEq(app.probe().billingStatus, 'ending', 'billing status ending at D-5');
      assert(app.byId('billingStatusText').textContent.includes('무료 체험 D-5 남음'), 'D-5 status text');
      app.switchTab('videos');
      await waitFor(() => app.byId('billingBanner'), 3000, 'D-5 warning banner');
      assert(!app.byId('billingBanner').className.includes('reached'), 'D-5 warning banner is soft (not reached style)');
      assertEq(app.byId('billingBannerText').textContent, '무료 체험이 5일 남았어요 · 종료 후에도 기존 파일은 평생 무료 열람', 'D-5 banner text');
      assert(app.byId('billingInfoBtn').textContent === '이용권 안내', 'banner has 이용권 안내 button');
      // 닫기 → 세션 동안 유지
      app.clickEl(app.byId('billingBannerClose'));
      assert(!app.byId('billingBanner'), 'D-5 banner dismissible');
      app.switchTab('notes');
      assert(!app.byId('billingBanner'), 'dismissed banner stays hidden on notes');
      app.switchTab('videos');
      assert(!app.byId('billingBanner'), 'dismissed banner stays hidden on videos');
      // 다시 D-5 설정 → 배너 복귀 + 이용권 안내 모달
      app.switchTab('security');
      await waitFor(() => app.byId('simTrialD5Btn'), 3000, 'sim d5 again');
      app.clickEl(app.byId('simTrialD5Btn'));
      app.switchTab('videos');
      await waitFor(() => app.byId('billingInfoBtn'), 3000, 'banner back');
      app.clickEl(app.byId('billingInfoBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'info modal');
      assertEq(app.byId('passModalTitle').textContent, 'LockOn 이용권 안내', 'info modal title');
      assert(app.byId('passModalText').textContent.includes('무료 체험이 D-5 남아 있습니다'), 'info modal shows remaining days');
      app.clickEl(app.byId('passCloseBtn'));

      // 체험 만료 시뮬레이션 → 새 추가만 차단
      app.switchTab('security');
      await waitFor(() => app.byId('simTrialExpiredBtn'), 3000, 'sim expired');
      app.clickEl(app.byId('simTrialExpiredBtn'));
      await waitFor(() => app.byId('billingStatusBadge') && app.byId('billingStatusBadge').textContent === '체험 종료', 3000, 'expired badge');
      assertEq(app.probe().billingStatus, 'expired', 'billing status expired');
      assert(app.probe().canAdd === false, 'canAdd false after trial expiry');
      assert(app.byId('billingStatusText').textContent.includes('무료 체험이 종료되었습니다'), 'expired status text');
      app.switchTab('videos');
      await waitFor(() => app.byId('billingBanner'), 3000, 'expired banner');
      assert(app.byId('billingBanner').className.includes('reached'), 'expired banner reached style');
      assert(app.byId('billingBannerText').textContent.includes('무료 체험이 종료되었습니다') && app.byId('billingBannerText').textContent.includes('평생 무료'), 'expired banner text');

      // 만료 상태에서도 기존 파일: 열람·재생·다운로드·삭제 + 메모 추가 허용
      await app.addNote('만료 후 메모', '메모는 체험 종료 후에도 무제한 저장됩니다.');
      assert(app.byId('vaultMain').textContent.includes('만료 후 메모'), 'notes still allowed after trial expiry');
      app.switchTab('videos');
      await waitFor(() => app.document.querySelectorAll('.item-card[data-kind="video"]').length === 1, 3000, 'existing video listed');
      app.clickEl(app.document.querySelector('.item-card[data-kind="video"]'));
      await waitFor(() => app.byId('detailVideo'), 3000, 'existing video detail after expiry');
      assert((app.byId('detailVideo').getAttribute('src') || '').startsWith('https://lockon.local/blob/'), 'existing video still playable after trial expiry (lifetime free)');
      app.clickEl(app.byId('detailDownloadBtn'));
      await waitFor(() => nb.calls.blobExport.length === 1, 3000, 'existing video downloadable after expiry');
      assertEq(nb.calls.blobExport[0].filename, 'big150.mp4', 'export uses original name after expiry');
      app.window.__aegisBlobExportResult({ status: 'ok' });
      app.clickEl(app.byId('detailCloseBtn'));
      await waitFor(() => !app.isVisible('modalRoot'), 2000, 'detail closed');

      // 만료 후 새 영상 추가 시도 → 파일 선택기 없이 이용권 선택 모달
      const importsBefore = nb.calls.blobImport.length;
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'pass modal at expiry');
      assertEq(nb.calls.blobImport.length, importsBefore, 'native picker NOT opened when trial expired');
      assert(app.byId('passModalTitle').textContent.includes('무료 체험이 종료되었습니다'), 'pass modal title at expiry');
      assert(app.byId('passModalText').textContent.includes('평생 무료') && app.byId('passModalText').textContent.includes('새 사진·영상·파일을 추가하려면 이용권을 선택'), 'pass modal text: existing lifetime free + select pass for new files');
      // 두 선택지 비교
      assertEq(app.byId('passWeeklyOption').querySelector('.pass-option-name').textContent, '일주일 패스', 'weekly option name');
      assertEq(app.byId('passWeeklyPrice').textContent, '₩3,900 ($2.99)', 'weekly price label');
      assert(app.byId('passWeeklyDesc').textContent.includes('7일 단기 이용') && app.byId('passWeeklyDesc').textContent.includes('자동결제 없음') && app.byId('passWeeklyDesc').textContent.includes('1회성'), 'weekly desc: 7 days, no auto-renew, one-time');
      assertEq(app.byId('passLifetimeOption').querySelector('.pass-option-name').textContent, '평생 이용권', 'lifetime option name');
      assertEq(app.byId('passLifetimeRecTag').textContent, '추천', 'lifetime recommended tag');
      assertEq(app.byId('passLifetimePrice').textContent, '₩29,900 ($33 글로벌 기준)', 'lifetime price label');
      assert(app.byId('passLifetimeDesc').textContent.includes('평생 무제한') && app.byId('passLifetimeDesc').textContent.includes('주간권 약 7.7회 가격'), 'lifetime desc: unlimited lifetime + ~7.7 weekly');
      const passNotice = app.byId('passTestNotice').textContent;
      assert(passNotice.includes('실제 과금 없는 테스트 모드') && passNotice.includes('INTERNET 권한이 없어 결제가 진행되지 않으며') && passNotice.includes('Google Play 결제·영수증 서버 검증으로 체험 시간 우회를 막습니다'), 'pass modal test notice: 실제 과금 없는 테스트 모드 + Play receipt verification planned');
      assertEq(app.byId('passWeeklyBtn').textContent, '테스트용 주간 패스 활성화', 'test weekly button label');
      assertEq(app.byId('passLifetimeBtn').textContent, '테스트용 평생권 활성화', 'test lifetime button label');
      // 닫기 → 변화 없음
      app.clickEl(app.byId('passCloseBtn'));
      assert(!app.probe().proActive && app.probe().canAdd === false, 'closing pass modal changes nothing');
      assertEq(app.window.localStorage.getItem('av_pro'), null, 'no av_pro written when closing modal');

      // 사진·파일·대용량 파일도 같은 모달로 차단 (선택기 열지 않음)
      app.switchTab('photos');
      await waitFor(() => app.byId('fabBtn'), 3000, 'photos fab');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'pass modal from photos');
      assert(app.byId('filePickerInput') === null, 'photo picker not opened when expired');
      app.clickEl(app.byId('passCloseBtn'));
      app.switchTab('files');
      await waitFor(() => app.byId('fabLargeBtn'), 3000, 'large file fab');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'pass modal from files');
      assert(app.byId('filePickerInput') === null, 'file picker not opened when expired');
      app.clickEl(app.byId('passCloseBtn'));
      app.clickEl(app.byId('fabLargeBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'pass modal from large file');
      assertEq(nb.calls.blobImport.length, importsBefore, 'large-file native picker not opened when expired');
      // 기존 파일 삭제는 계속 허용
      app.clickEl(app.byId('passCloseBtn'));
      app.switchTab('videos');
      await waitFor(() => app.document.querySelectorAll('.item-card[data-kind="video"]').length === 1, 3000, 'video listed for delete');
      app.clickEl(app.document.querySelector('.item-card[data-kind="video"]'));
      await waitFor(() => app.byId('detailDeleteBtn'), 3000, 'detail delete');
      app.clickEl(app.byId('detailDeleteBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'delete confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => nb.calls.blobDelete.includes(hexId('1')) && app.document.querySelectorAll('.item-card[data-kind="video"]').length === 0, 4000, 'existing video deleted after expiry');
      assert(app.toastText().includes('삭제했습니다'), 'delete toast after expiry');

      // 모달에서 테스트용 주간 패스 활성화 → 7일 카운트다운 + 다시 추가 가능
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passWeeklyBtn'), 3000, 'pass modal weekly');
      app.clickEl(app.byId('passWeeklyBtn'));
      await waitFor(() => app.probe().proActive, 3000, 'weekly pass active');
      assert(app.toastText().includes('테스트용 주간 패스가 활성화되었습니다'), 'weekly test toast');
      assertEq(app.probe().billingStatus, 'weekly', 'billing status weekly');
      assertEq(app.probe().passPlan, 'weekly', 'pass plan weekly');
      const weeklyRec = JSON.parse(app.window.localStorage.getItem('av_pro'));
      assert(weeklyRec.pro === true && weeklyRec.test === true && weeklyRec.plan === 'weekly', 'av_pro stores weekly test pass');
      assert(weeklyRec.until - weeklyRec.since === 7 * 86400000, 'weekly pass lasts exactly 7 days');
      assertEq(app.probe().trialRemainDays, 0, 'trial still expired while weekly pass active');
      // 주간 패스 배너 (7일 카운트다운) + 추가 허용(maxBytes 0)
      await waitFor(() => app.byId('billingBanner'), 3000, 'weekly banner');
      assert(app.byId('billingBanner').className.includes('pass'), 'weekly banner pass style');
      assert(app.byId('billingBannerText').textContent.includes('주간 패스 D-7 남음'), 'weekly banner countdown D-7');
      await nativeAddBlob(app, nb, { blobId: hexId('2'), name: 'weekly50.mp4', size: 50 * MB });
      assertEq(nb.calls.blobImport[nb.calls.blobImport.length - 1].maxBytes, 0, 'weekly pass: maxBytes 0 (unlimited)');
      // 보안 탭 배지/문구
      app.switchTab('security');
      await waitFor(() => app.byId('billingStatusBadge') && app.byId('billingStatusBadge').textContent === '주간 패스 D-7', 3000, 'weekly badge D-7');
      assert(app.byId('billingStatusText').textContent.includes('주간 패스 D-7 남음'), 'weekly status text countdown');
      assertEq(app.byId('simWeeklyBtn').textContent, '주간 패스 해제', 'weekly sim button toggles to 해제');

      // 테스트용 평생권 활성화 → 만료 없음 + 배너 없음
      app.clickEl(app.byId('simLifetimeBtn'));
      await waitFor(() => app.probe().passPlan === 'lifetime' && app.probe().billingStatus === 'lifetime', 3000, 'lifetime active');
      assert(app.toastText().includes('테스트용 평생권이 활성화되었습니다'), 'lifetime test toast');
      const lifeRec = JSON.parse(app.window.localStorage.getItem('av_pro'));
      assert(lifeRec.plan === 'lifetime' && lifeRec.until === 0, 'av_pro lifetime: plan lifetime, until 0');
      await waitFor(() => app.byId('billingStatusBadge') && app.byId('billingStatusBadge').textContent === '평생 이용권', 3000, 'lifetime badge');
      assert(app.byId('billingStatusText').textContent.includes('만료 없이'), 'lifetime status text');
      assertEq(app.byId('simLifetimeBtn').textContent, '평생권 해제', 'lifetime sim button toggles to 해제');
      app.switchTab('videos');
      assert(!app.byId('billingBanner'), 'no banner when lifetime active');
      await nativeAddBlob(app, nb, { blobId: hexId('3'), name: 'life300.mp4', size: 300 * MB });
      assertEq(nb.calls.blobImport[nb.calls.blobImport.length - 1].maxBytes, 0, 'lifetime: maxBytes 0 (unlimited)');

      // 평생권 해제 → 체험 만료 상태로 복귀 (새 추가 다시 차단)
      app.switchTab('security');
      await waitFor(() => app.byId('simLifetimeBtn'), 3000, 'lifetime toggle back');
      app.clickEl(app.byId('simLifetimeBtn'));
      await waitFor(() => !app.probe().proActive, 3000, 'lifetime off');
      assertEq(app.window.localStorage.getItem('av_pro'), null, 'av_pro removed when lifetime pass released');
      assertEq(app.probe().billingStatus, 'expired', 'back to expired after pass released');
      app.switchTab('videos');
      await waitFor(() => app.byId('billingBanner'), 3000, 'expired banner returns');
      const importsEnd = nb.calls.blobImport.length;
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'pass modal again after release');
      assertEq(nb.calls.blobImport.length, importsEnd, 'add blocked again after pass released');
      app.clickEl(app.byId('passCloseBtn'));
      assertEq(app.errors.length, 0, 'no runtime errors in trial flow');
    } finally { app.cleanup(); }
  });

  /* ---------- 22. 브리지 없는 환경(미니앱·브라우저) 폴백 ---------- */
  await test('22. v1.0.5 브리지 없는 환경(미니앱·브라우저): 영상 탭 안드로이드 전용 안내 배지 · 15MB 이하 소형 영상 IndexedDB+ObjectURL 재생 · 15MB 초과 거부 · 모달 닫기/잠금 시 ObjectURL 해제', async () => {
    const app = bootApp();
    try {
      await openVaultFresh(app);
      app.switchTab('videos');
      await waitFor(() => app.byId('fabBtn'), 3000, 'videos fab (no bridge)');
      assert(!!app.byId('videoAndroidOnlyBadge'), 'android-only badge visible without native bridge');
      assert(app.byId('videoAndroidOnlyBadge').textContent.includes('안드로이드 앱'), 'badge explains Android-only streaming');
      assert(app.byId('vaultMain').textContent.includes('15MB 이하 소형 영상'), 'empty card mentions 15MB small-video fallback');
      // 파일 탭에는 대용량 파일 버튼 없음
      app.switchTab('files');
      await waitFor(() => app.byId('fabBtn'), 3000, 'files fab (no bridge)');
      assert(!app.byId('fabLargeBtn'), 'no large-file native FAB without bridge');
      // 보안 탭 안내
      app.switchTab('security');
      await waitFor(() => app.byId('deviceStorageText'), 3000, 'device storage text');
      assert(app.byId('deviceStorageText').textContent.includes('브라우저·미니앱 모드'), 'security tab: browser/mini-app mode note');
      assert(app.byId('streamInfoText').textContent.includes('브라우저·미니앱 모드 — 15MB 이하 소형 영상만 지원'), 'security tab: streaming info fallback text');

      // 소형 영상 추가 (IndexedDB ObjectURL 폴백)
      app.switchTab('videos');
      await waitFor(() => app.byId('fabBtn'), 3000, 'videos fab 2');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'video picker');
      assertEq(app.byId('filePickerInput').accept, 'video/*', 'video picker accept=video/*');
      app.setPickerFile(app.makeFile('small.mp4', 'video/mp4', Buffer.alloc(2048, 7)));
      await waitFor(() => app.document.querySelectorAll('.item-card[data-kind="video"]').length === 1, 5000, 'small video saved');
      assert(app.toastText().includes('영상을 암호화해 저장했습니다'), 'small video saved toast');
      assert(app.byId('vaultMain').textContent.includes('금고 내 저장'), 'small video card tagged 금고 내 저장');
      const dump = await app.dumpStorage();
      assert(!app.storageSearchText(dump).includes('small.mp4'), 'small video metadata encrypted at rest');
      // 상세 재생: ObjectURL
      const origCreate = app.window.URL.createObjectURL;
      let revoked = [];
      app.window.URL.revokeObjectURL = (u) => { revoked.push(u); };
      app.clickEl(app.document.querySelector('.item-card[data-kind="video"]'));
      await waitFor(() => app.byId('detailVideo'), 3000, 'small video detail');
      const src = app.byId('detailVideo').getAttribute('src') || '';
      assert(src.startsWith('blob:'), 'small video plays via ObjectURL blob: src');
      assert(app.probe().activeVideo, 'activeVideo set for small video');
      assert(app.byId('detailVideoNote').textContent.includes('15MB 이하'), 'detail note explains small-video ObjectURL');
      app.clickEl(app.byId('detailCloseBtn'));
      await waitFor(() => !app.probe().activeVideo, 2000, 'video cleared on modal close');
      assert(revoked.length >= 1 && revoked[0] === src, 'ObjectURL revoked when modal closes');
      // 15MB 초과 영상 거부
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('filePickerInput'), 3000, 'video picker 2');
      app.setPickerFile(app.makeFile('huge.mp4', 'video/mp4', Buffer.alloc(15 * 1024 * 1024 + 1, 1)));
      await waitFor(() => app.toastText().includes('15MB를 넘는 영상'), 3000, '15MB reject toast');
      assertEq(app.document.querySelectorAll('.item-card[data-kind="video"]').length, 1, 'huge video not saved');
      // 사용량 표시(소형 영상 1개)
      app.switchTab('security');
      await waitFor(() => app.byId('quotaUsageText'), 3000, 'quota usage text');
      assert(app.byId('quotaUsageText').textContent.includes('2.0 KB'), 'security usage shows 2.0 KB for small video');
      assert(!app.byId('quotaWarnBanner'), 'no banner at tiny usage');
      assertEq(app.errors.length, 0, 'no runtime errors in bridge-less fallback');
    } finally { app.cleanup(); }
  });

  /* ---------- 23. 저장 공간 표시 · 취소/실패/잠금 흐름 · 대용량 파일 · 초기화 ---------- */
  await test('23. v1.0.5 저장 공간 표시(StatFs 응답)·가져오기 취소/실패/locked·잠긴 사이 도착 결과 폐기·대용량 파일 스트리밍·내보내기 not_found/locked·초기화 시 wipeBlobs', async () => {
    const nb = makeNativeBridge(PEPPER, { storageInfo: { available: true, freeBytes: 5 * 1024 * 1024 * 1024, vaultUsedBytes: 3 * 1024 * 1024, blobCount: 2, blobBytes: 3 * 1024 * 1024 } });
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await openVaultFresh(app);
      app.switchTab('security');
      await waitFor(() => app.byId('deviceStorageText'), 3000, 'device storage text');
      const ds = app.byId('deviceStorageText').textContent;
      assert(ds.includes('5.00 GB') && ds.includes('3.00 MB') && ds.includes('암호화 파일 2개'), 'security tab shows device free space + vault used (StatFs mock)');
      assert(app.byId('streamInfoText').textContent.includes('vault_blobs') && app.byId('streamInfoText').textContent.includes('Range 206'), 'security tab shows native streaming info');

      // 가져오기 취소
      app.switchTab('videos');
      await waitFor(() => app.byId('fabBtn'), 3000, 'videos fab');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => nb.calls.blobImport.length === 1 && app.isVisible('busyOverlay'), 3000, 'import started');
      app.window.__aegisBlobImportResult({ status: 'cancelled', kind: 'video' });
      assert(app.toastText().includes('영상 선택을 취소했습니다'), 'cancel toast');
      assert(!app.isVisible('busyOverlay'), 'busy hidden after cancel');
      assertEq(app.probe().itemCount, 1, 'no item saved on cancel (only settings)');
      // 취소 후에는 guard 해제 → 바로 잠금 가능
      app.window.__aegisNativeAutoLock('pause');
      assert(!app.probe().unlocked, 'auto-lock works right after cancelled picker (guard cleared)');
      assert(app.isVisible('lockScreen'), 'lock screen shown');

      // 잠금 상태에서 pickImportBlob → locked 안내
      nb.bridge.pickImportBlob = (kind, max) => { nb.calls.blobImport.push({ kind: String(kind), maxBytes: Number(max) }); return 'locked'; };
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock again');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped');
      app.switchTab('videos');
      await waitFor(() => app.byId('fabBtn'), 3000, 'videos fab 2');
      app.clickEl(app.byId('fabBtn'));
      assert(app.toastText().includes('금고 세션이 잠겨 있습니다'), 'locked toast when native returns locked');
      assert(!app.isVisible('busyOverlay'), 'no busy overlay when locked');

      // 실패 결과
      nb.bridge.pickImportBlob = (kind, max) => { nb.calls.blobImport.push({ kind: String(kind), maxBytes: Number(max) }); return 'started'; };
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.isVisible('busyOverlay'), 3000, 'import started 2');
      app.window.__aegisBlobImportResult({ status: 'error', kind: 'video' });
      assert(app.toastText().includes('암호화 저장에 실패했습니다'), 'error toast on import failure');
      assert(!app.isVisible('busyOverlay'), 'busy hidden after failure');

      // 금고가 잠긴 사이 도착한 OK 결과 → 즉시 deleteBlob 폐기(메타데이터 저장 안 함)
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.isVisible('busyOverlay'), 3000, 'import started 3');
      app.window.dispatchEvent(new app.window.Event('pagehide'));
      await waitFor(() => !app.probe().unlocked, 3000, 'locked by pagehide');
      const delBefore = nb.calls.blobDelete.length;
      app.window.__aegisBlobImportResult({ status: 'ok', kind: 'video', blobId: hexId('9'), name: 'late.mp4', mime: 'video/mp4', size: 5000 });
      await waitFor(() => nb.calls.blobDelete.includes(hexId('9')), 3000, 'late blob deleted');
      assert(nb.calls.blobDelete.length === delBefore + 1, 'deleteBlob called for result arriving after lock');
      assert(app.probe().itemCount === 0, 'no item saved for late result (locked state cleared)');

      // 대용량 파일 스트리밍 가져오기 (files 탭 #fabLargeBtn)
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock for large file');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped 2');
      app.switchTab('files');
      await waitFor(() => app.byId('fabLargeBtn'), 3000, 'large file fab');
      app.clickEl(app.byId('fabLargeBtn'));
      await waitFor(() => nb.calls.blobImport[nb.calls.blobImport.length - 1].kind === 'file', 3000, 'pickImportBlob file');
      app.window.__aegisBlobImportResult({ status: 'ok', kind: 'file', blobId: hexId('b'), name: 'big-archive.zip', mime: 'application/zip', size: 700 * 1024 * 1024 });
      await waitFor(() => app.document.querySelectorAll('.item-card[data-kind="file"]').length === 1, 5000, 'large file item');
      assert(app.byId('vaultMain').textContent.includes('big-archive.zip'), 'large file listed in files tab');
      assert(app.toastText().includes('파일을 암호화해 저장했습니다'), 'large file saved toast');
      app.clickEl(app.document.querySelector('.item-card[data-kind="file"]'));
      await waitFor(() => app.byId('detailBlobFileNote'), 3000, 'blob file detail');
      assert(!app.byId('fileTextPreview'), 'no text preview for blob-backed file');
      app.clickEl(app.byId('detailDownloadBtn'));
      await waitFor(() => nb.calls.blobExport.length === 1, 3000, 'exportBlob for large file');
      assertEq(nb.calls.blobExport[0].filename, 'big-archive.zip', 'large file export filename');
      assertEq(nb.calls.blobExport[0].mime, 'application/zip', 'large file export mime');
      app.window.__aegisBlobExportResult({ status: 'cancelled' });
      assert(app.toastText().includes('파일 저장을 취소했습니다'), 'export cancel toast');
      app.clickEl(app.byId('detailCloseBtn'));

      // export not_found / locked 반환 안내
      nb.bridge.exportBlob = (blobId, filename, mime) => { nb.calls.blobExport.push({ blobId: String(blobId), filename: String(filename), mime: String(mime) }); return 'not_found'; };
      app.clickEl(app.document.querySelector('.item-card[data-kind="file"]'));
      await waitFor(() => app.byId('detailDownloadBtn'), 3000, 'detail again');
      app.clickEl(app.byId('detailDownloadBtn'));
      assert(app.toastText().includes('암호화된 데이터를 찾을 수 없습니다'), 'export not_found toast');
      nb.bridge.exportBlob = (blobId, filename, mime) => { nb.calls.blobExport.push({ blobId: String(blobId), filename: String(filename), mime: String(mime) }); return 'locked'; };
      app.clickEl(app.byId('detailDownloadBtn'));
      assert(app.toastText().includes('금고 세션이 잠겨 있습니다'), 'export locked toast');
      app.clickEl(app.byId('detailCloseBtn'));

      // 초기화 → wipeBlobs + av_pro 제거 + 금고 초기화 화면
      app.window.localStorage.setItem('av_pro', JSON.stringify({ pro: true, test: true, since: 1 }));
      app.switchTab('security');
      await waitFor(() => app.byId('resetVaultBtn'), 3000, 'reset button');
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reset confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.isVisible('setupScreen'), 5000, 'setup screen after reset');
      assert(nb.calls.wipeBlobs >= 1, 'wipeBlobs() called on full reset');
      assert(app.window.localStorage.getItem('av_pro') === null, 'av_pro cleared on reset');
      assert(app.window.localStorage.getItem('av_trial') === null, 'av_trial cleared on reset');
      assert(nb.calls.lockSession >= 1, 'lockSession called on reset');
      assertEq(app.errors.length, 0, 'no runtime errors in storage/edge flow');
    } finally { app.cleanup(); }
  });

  /* ---------- 24. v1.0.6 경계·만료·초기화·버전·무료 체험 재시작 ---------- */
  await test('24. v1.0.6 경계·만료: D-8 무배너/D-7 배너 · 주간 패스 만료 후 차단+모달 · 평생권은 체험 만료와 무관 · v1.0.5 금고 업그레이드 첫 실행 av_trial 기록 · 초기화 시 av_trial/av_pro 리셋 · INTERNET 0', async () => {
    const DAY = 86400000;
    const MB = 1024 * 1024;
    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge });
    try {
      await openVaultFresh(app);
      // D-8 (경계): 예고 배너 없음 / D-7: 배너 표시
      app.window.localStorage.setItem('av_trial', JSON.stringify({ startAt: Date.now() - 22 * DAY, trialDays: 30 }));
      app.switchTab('videos');
      await waitFor(() => app.probe().billingStatus === 'trial', 3000, 'D-8 status');
      assertEq(app.probe().trialRemainDays, 8, 'D-8 remaining days = 8 (no warning phase)');
      assert(!app.byId('billingBanner'), 'D-8: no trial banner (warn starts at D-7)');
      app.window.localStorage.setItem('av_trial', JSON.stringify({ startAt: Date.now() - 23 * DAY, trialDays: 30 }));
      app.switchTab('notes');
      app.switchTab('videos');
      await waitFor(() => app.byId('billingBanner'), 3000, 'D-7 banner');
      assert(app.probe().billingStatus === 'ending' && app.probe().trialRemainDays === 7, 'D-7 remaining days = 7 (ending phase)');
      assert(app.byId('billingBannerText').textContent.includes('무료 체험이 7일 남았어요'), 'D-7 banner text');
      // 체험 D-7에서도 새 영상 추가는 허용(maxBytes 0)
      await nativeAddBlob(app, nb, { blobId: hexId('4'), name: 'd7.mp4', size: 200 * MB });
      assertEq(nb.calls.blobImport[0].maxBytes, 0, 'D-7: adding still allowed, maxBytes 0');
      assertEq(app.probe().itemCount, 2, 'D-7: 200MB item stored uncompelled by quota');

      // 주간 패스 만료: until이 과거 → 활성 아님 + 만료 모달
      const now = Date.now();
      app.window.localStorage.setItem('av_pro', JSON.stringify({ pro: true, test: true, plan: 'weekly', since: now - 8 * DAY, until: now - 1 * DAY }));
      app.window.localStorage.setItem('av_trial', JSON.stringify({ startAt: now - 40 * DAY, trialDays: 30 }));
      // 재렌더 유도
      app.switchTab('notes');
      app.switchTab('videos');
      await waitFor(() => app.probe().billingStatus === 'expired', 3000, 'weekly expired status');
      assert(!app.probe().proActive, 'weekly pass expired → proActive false');
      assert(app.probe().canAdd === false, 'weekly pass expired → canAdd false');
      const importsBeforeExpired = nb.calls.blobImport.length;
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'weekly expired pass modal');
      assertEq(app.byId('passModalTitle').textContent, '주간 패스가 만료되었습니다', 'weekly expired modal title');
      assertEq(nb.calls.blobImport.length, importsBeforeExpired, 'native picker not opened when weekly pass expired');
      // 모달에서 테스트용 평생권 활성화 → 체험 만료와 무관하게 무제한
      app.clickEl(app.byId('passLifetimeBtn'));
      await waitFor(() => app.probe().passPlan === 'lifetime' && app.probe().canAdd === true, 3000, 'lifetime from modal');
      // 평생권인데 체험 시작은 100일 전이어도 추가 가능
      app.window.localStorage.setItem('av_trial', JSON.stringify({ startAt: Date.now() - 100 * DAY, trialDays: 30 }));
      await nativeAddBlob(app, nb, { blobId: hexId('5'), name: 'forever.mp4', size: 500 * MB });
      assertEq(nb.calls.blobImport[nb.calls.blobImport.length - 1].maxBytes, 0, 'lifetime: maxBytes 0 regardless of trial start');
      assertEq(app.probe().billingStatus, 'lifetime', 'billing status lifetime even when trial start 100 days ago');
      assertEq(app.probe().itemCount, 3, 'lifetime: 500MB item added');

      // v1.0.5 금고 업그레이드 시나리오: av_trial 없음 → 다음 해제 시 첫 실행으로 기록 (D-30)
      app.window.localStorage.removeItem('av_trial');
      app.window.localStorage.removeItem('av_pro');
      await app.lock();
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock after removing av_trial (v1.0.5 upgrade)');
      await waitFor(() => app.probe().unlocked, 3000, 'unlocked for upgrade check');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door closed after upgrade unlock');
      const upgradedTrial = JSON.parse(app.window.localStorage.getItem('av_trial'));
      assert(!!upgradedTrial && Math.abs(Date.now() - upgradedTrial.startAt) < 60000, 'v1.0.5 vault first run after upgrade records av_trial.startAt = now');
      assertEq(app.probe().trialRemainDays, 30, 'upgraded vault starts at D-30');

      // 보안 탭 시뮬레이션: D-5 → 체험 초기화(D-30) → 다시 배너 없음
      app.switchTab('security');
      await waitFor(() => app.byId('simTrialResetBtn'), 3000, 'reset sim button');
      app.clickEl(app.byId('simTrialD5Btn'));
      await waitFor(() => app.probe().billingStatus === 'ending', 3000, 'D-5 sim');
      app.clickEl(app.byId('simTrialResetBtn'));
      await waitFor(() => app.probe().billingStatus === 'trial' && app.probe().trialRemainDays === 30, 3000, 'trial reset to D-30');
      assert(app.toastText().includes('무료 체험을 D-30부터 다시 시작'), 'trial reset toast');
      app.switchTab('videos');
      assert(!app.byId('billingBanner'), 'no banner after trial reset');

      // 금고 초기화 → av_trial / av_pro 상태 리셋
      app.window.localStorage.setItem('av_pro', JSON.stringify({ pro: true, test: true, plan: 'lifetime', since: 1, until: 0 }));
      app.switchTab('security');
      await waitFor(() => app.byId('resetVaultBtn'), 3000, 'reset button');
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reset confirm');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.isVisible('setupScreen'), 5000, 'setup screen after reset');
      assertEq(app.window.localStorage.getItem('av_trial'), null, 'av_trial cleared on vault reset');
      assertEq(app.window.localStorage.getItem('av_pro'), null, 'av_pro cleared on vault reset');
      assert(nb.calls.wipeBlobs >= 1, 'wipeBlobs called on reset');
      // 새 금고 생성 → 다시 D-30 체험 시작
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door closed after re-setup');
      const newTrial = JSON.parse(app.window.localStorage.getItem('av_trial'));
      assert(!!newTrial && Math.abs(Date.now() - newTrial.startAt) < 60000, 'new vault after reset starts fresh D-30 trial');
      assertEq(app.probe().trialRemainDays, 30, 'trial restarts at D-30 for a new vault');
      assertEq(app.probe().billingStatus, 'trial', 'new vault billing status trial');

      // INTERNET 권한 0 유지 (trial 모드에서도)
      const manifest = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/AndroidManifest.xml'), 'utf8');
      assert(!manifest.includes('android.permission.INTERNET') && !/android.permission\./.test(manifest), 'Manifest keeps zero system permissions including INTERNET');
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      assert(html.includes('QUOTA_CONFIG.mode === \'trial\'') || html.includes("mode: 'trial'"), 'trial mode is the shipped default');
      assertEq(app.errors.length, 0, 'no runtime errors in boundary/expiry/reset flow');
    } finally { app.cleanup(); }
  });

  /* ---------- 25. v1.0.7 KO/EN 전면 다국어 · 글로벌 슬로건 · 달러 표기 ---------- */
  await test('25. v1.0.7 다국어: navigator.language 자동 감지(ko-KR/ja-JP/en-US) · KO|EN 토글(av_lang·html lang) · 셋업/잠금/5탭/보안/모달/배너 영문 전환 · $2.99/$33 · 잠금 없이 데이터 유지', async () => {
    function textHasHangul(node) {
      if (!node) return false;
      const clone = node.cloneNode(true);
      // 한국어/English 언어 선택 버튼은 각 언어의 고유 표기(한국어)를 그대로 두므로 제외
      clone.querySelectorAll('script,style,.lang-btn').forEach(x => x.remove());
      return /[\uac00-\ud7a3]/.test(clone.textContent);
    }
    // (a) 기기 언어 자동 감지
    for (const [nav, expect] of [['ko-KR', 'ko'], ['en-US', 'en'], ['ja-JP', 'en'], ['ko', 'ko'], ['en-GB', 'en']]) {
      const a = bootApp({ lang: nav });
      try {
        await waitFor(() => a.isVisible('setupScreen'), 4000, 'setup screen ' + nav);
        assertEq(a.probe().lang, expect, 'navigator.language ' + nav + ' -> ' + expect);
        assertEq(a.document.documentElement.lang, expect, 'html lang synced for ' + nav);
        assertEq(a.window.localStorage.getItem('av_lang'), expect, 'av_lang saved on boot for ' + nav);
        if (expect === 'en') {
          assertEq(a.byId('setupSlogan').textContent, 'Zero Internet. Zero Ads. Just Your Vault.', 'EN slogan visible (' + nav + ')');
          assertEq(a.byId('setupTitle').textContent, 'Draw your unlock pattern', 'EN setup title (' + nav + ')');
          assertEq(a.byId('setupMsg').textContent, 'Connect at least 6 dots for security.', 'EN setup hint (' + nav + ')');
          assertEq(a.byId('setupNoRecoveryNotice').textContent.includes('No recovery code'), true, 'EN no-recovery notice (' + nav + ')');
          assert(!textHasHangul(a.byId('setupScreen')), 'EN setup screen has no Hangul (' + nav + ')');
        } else {
          assertEq(a.byId('setupSlogan').textContent, '인터넷 0개. 광고 0개. 오직 나만의 금고.', 'KO slogan visible (' + nav + ')');
          assertEq(a.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'KO setup title (' + nav + ')');
        }
        assertEq(a.errors.length, 0, 'no errors on boot (' + nav + ')');
      } finally { a.cleanup(); }
    }

    const nb = makeNativeBridge(PEPPER);
    const app = bootApp({ nativeBridge: nb.bridge, lang: 'ko-KR' });
    try {
      await waitFor(() => app.isVisible('setupScreen'), 4000, 'setup screen ko');
      // (b) 셋업 화면 KO | EN 토글
      assert(app.byId('setupLangKo').classList.contains('active'), 'KO toggle active initially');
      app.clickEl(app.byId('setupLangEn'));
      assertEq(app.probe().lang, 'en', 'setup toggle sets lang en');
      assertEq(app.window.localStorage.getItem('av_lang'), 'en', 'setup toggle saves av_lang=en');
      assertEq(app.document.documentElement.lang, 'en', 'setup toggle syncs html lang en');
      assertEq(app.document.title, 'LockOn', 'document.title EN');
      assertEq(app.byId('setupTitle').textContent, 'Draw your unlock pattern', 'setup title EN after toggle');
      assertEq(app.byId('setupMsg').textContent, 'Connect at least 6 dots for security.', 'setup msg EN after toggle');
      assertEq(app.byId('setupNoRecoveryNotice').textContent.includes('No recovery code'), true, 'no-recovery notice EN');
      assertEq(app.byId('setupRestoreBtn').textContent, 'Restore Encrypted Backup', 'restore button EN');
      assert(app.byId('setupLangEn').classList.contains('active') && !app.byId('setupLangKo').classList.contains('active'), 'EN toggle active');
      assert(!textHasHangul(app.byId('setupScreen')), 'EN setup screen has no Hangul');
      app.drawPattern(SHORT5, { canvas: app.byId('setupPad') });
      await waitFor(() => app.byId('setupMsg').textContent.includes('at least 6'), 3000, 'EN min-6 message');
      assert(!textHasHangul(app.byId('setupMsg')), 'EN min-6 error message has no Hangul');
      app.clickEl(app.byId('setupLangKo'));
      assertEq(app.byId('setupTitle').textContent, '잠금 해제 패턴을 그려 주세요', 'toggle back to KO title');
      assertEq(app.byId('setupMsg').textContent, '보안을 위해 최소 6개의 점을 연결해 주세요.', 'toggle back to KO msg');
      assertEq(app.window.localStorage.getItem('av_lang'), 'ko', 'av_lang=ko saved');
      // (c) EN 상태에서 금고 생성
      app.clickEl(app.byId('setupLangEn'));
      await app.setupVault(PAT);
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped en');
      assertEq(app.probe().lang, 'en', 'vault in EN');
      assertEq(app.byId('lockBtn').textContent, 'Lock', 'lock button EN');
      assertEq(app.byId('vaultSlogan').textContent, 'Zero Internet. Zero Ads. Just Your Vault.', 'vault slogan EN');
      assertEq(app.byId('vaultStatusLabel').textContent, 'Encryption Active', 'vault status EN');
      assertEq(Array.from(app.document.querySelectorAll('.vault-tab')).map(b => b.textContent).join(','), 'Notes,Photos,Videos,Files,Security', '5 tabs EN');
      // (d) 4개 탭 빈 상태 EN · FAB EN
      for (const [tab, text] of [['notes', 'No notes yet'], ['photos', 'No photos yet'], ['videos', 'No videos yet'], ['files', 'No files yet']]) {
        app.switchTab(tab);
        await sleep(30);
        assert(app.byId('vaultMain').textContent.includes(text), tab + ' empty state EN');
        assert(!textHasHangul(app.byId('vaultMain')), tab + ' tab has no Hangul in EN');
        assert(app.byId('fabBtn') && !/[\uac00-\ud7a3]/.test(app.byId('fabBtn').textContent), tab + ' FAB EN');
      }
      // (e) 보안 탭 EN · 영문 보안 용어 · $2.99 / $33
      app.switchTab('security');
      await waitFor(() => app.byId('billingStatusText'), 3000, 'billing card');
      const secText = app.byId('vaultMain').textContent;
      assert(!textHasHangul(app.byId('vaultMain')), 'security tab has no Hangul in EN');
      assert(secText.includes('BILLING · FREE TRIAL · PASSES'), 'billing heading EN');
      assert(secText.includes('$2.99') && secText.includes('$33'), 'EN prices $2.99 / $33 shown');
      assert(secText.includes('7-day one-time pass') && secText.includes('One-time · Lifetime'), 'EN pass price terms ($2.99 7-day one-time pass / $33 One-time · Lifetime)');
      assert(!secText.includes('₩'), 'EN billing card shows no won prices');
      assert(secText.includes('Android Keystore Binding'), 'EN term Android Keystore Binding');
      assert(secText.includes('PBKDF2-SHA256 (600,000 rounds)'), 'EN term PBKDF2-SHA256 (600,000 rounds)');
      assert(secText.includes('No Recovery Code — Pattern Only'), 'EN term No Recovery Code — Pattern Only');
      assert(secText.includes('AES-256-GCM Chunk Streaming'), 'EN term AES-256-GCM Chunk Streaming');
      assert(secText.includes('LANGUAGE · Language'), 'language card EN heading');
      assert(app.byId('langEnBtn').classList.contains('active') && !app.byId('langKoBtn').classList.contains('active'), 'security language row shows English active');
      // (f) 메모 추가 후 보안 탭에서 KO 전환: 재잠금 없음 · 데이터 유지 · 즉시 재렌더
      await app.addNote('English Note', 'Body in English');
      app.switchTab('security');
      await waitFor(() => app.byId('langKoBtn'), 3000, 'langKoBtn');
      assert(app.probe().unlocked, 'unlocked before language switch');
      app.clickEl(app.byId('langKoBtn'));
      assert(app.probe().unlocked && !app.probe().dekNull, 'language switch does not lock vault');
      assertEq(app.probe().lang, 'ko', 'lang ko after security switch');
      assertEq(app.window.localStorage.getItem('av_lang'), 'ko', 'av_lang=ko saved');
      assertEq(app.document.documentElement.lang, 'ko', 'html lang ko');
      assert(app.byId('vaultMain').textContent.includes('BILLING · 무료 체험 · 이용권'), 'security tab re-rendered KO immediately');
      assert(app.byId('vaultMain').textContent.includes('₩3,900 ($2.99)') && app.byId('vaultMain').textContent.includes('₩29,900 ($33 글로벌 기준)'), 'KO prices preserved');
      assert(app.byId('langKoBtn').classList.contains('active'), 'KO row button active after switch');
      assert(app.probe().itemCount >= 1, 'data preserved after switch');
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('English Note'), 'note preserved after switch');
      assertEq(app.byId('fabBtn').textContent, '+ 새 메모', 'notes FAB KO');
      // (g) 다시 EN으로 전환 후 체험 만료 시뮬레이션 → 만료 배너 · 이용권 모달 EN ($2.99 / $33)
      app.switchTab('security');
      app.clickEl(app.byId('langEnBtn'));
      await waitFor(() => app.byId('simTrialExpiredBtn'), 3000, 'security EN');
      app.clickEl(app.byId('simTrialExpiredBtn'));
      await waitFor(() => app.byId('billingStatusBadge').textContent === 'Trial ended', 3000, 'expired badge EN');
      assert(!textHasHangul(app.byId('vaultMain')), 'security tab EN after expiry has no Hangul');
      app.switchTab('photos');
      await waitFor(() => app.byId('billingBannerText'), 3000, 'banner on photos');
      assert(app.byId('billingBannerText').textContent.includes('Your free trial has ended'), 'expired banner EN on photos');
      assert(!textHasHangul(app.byId('billingBanner')), 'banner EN has no Hangul');
      app.clickEl(app.byId('fabBtn'));
      await waitFor(() => app.byId('passModalTitle'), 3000, 'pass modal EN');
      const modalText = app.byId('modalRoot').textContent;
      assert(!textHasHangul(app.byId('modalRoot')), 'pass modal EN has no Hangul');
      assert(modalText.includes('Your free trial has ended'), 'pass modal EN title');
      assertEq(app.byId('passWeeklyPrice').textContent, '$2.99', 'EN weekly price $2.99');
      assertEq(app.byId('passLifetimePrice').textContent, '$33', 'EN lifetime price $33');
      assert(modalText.includes('7-Day Pass') && modalText.includes('Lifetime Pass'), 'EN pass option names');
      assert(modalText.includes('7-day one-time pass'), 'EN weekly desc 7-day one-time pass');
      assert(modalText.includes('One-time · Lifetime'), 'EN lifetime desc One-time · Lifetime');
      assert(modalText.includes('Zero Internet Permission'), 'EN test notice uses Zero Internet Permission');
      assert(!modalText.includes('₩'), 'EN pass modal has no won amounts');
      // 주간 패스 활성화 → EN 배너
      app.clickEl(app.byId('passWeeklyBtn'));
      await waitFor(() => app.byId('billingBannerText') && app.byId('billingBannerText').textContent.includes('Weekly pass'), 3000, 'weekly banner EN');
      assert(app.byId('billingBannerText').textContent.includes('Weekly pass · D-7 left'), 'weekly banner EN');
      assert(!textHasHangul(app.byId('billingBanner')), 'weekly banner EN has no Hangul');
      // (h) 잠금 화면: KO로 전환 → 오답 → English 토글 → 오류 메시지 즉시 영문 · 잠금 유지
      await app.lock();
      app.clickEl(app.byId('lockLangKo'));
      assertEq(app.probe().lang, 'ko', 'lock toggle KO');
      assertEq(app.byId('lockTitle').textContent, '패턴으로 잠금 해제', 'lock title KO');
      assertEq(app.byId('lockHideLineText').textContent, '패턴 선 숨기기', 'hide-line label KO');
      assertEq(app.byId('pinOkBtn').textContent, '확인', 'PIN ok KO');
      app.drawPattern(WRONG, { canvas: app.byId('patternPad') });
      await waitFor(() => app.byId('lockStatus').textContent.includes('일치하지 않습니다'), 15000, 'wrong pattern KO message');
      app.clickEl(app.byId('lockLangEn'));
      assertEq(app.probe().lang, 'en', 'lock toggle EN');
      assertEq(app.window.localStorage.getItem('av_lang'), 'en', 'lock toggle saves av_lang=en');
      assert(app.byId('lockStatus').textContent.includes('Incorrect pattern'), 'lock error re-rendered in EN');
      assert(!textHasHangul(app.byId('lockScreen')), 'lock screen EN has no Hangul');
      assert(!app.isVisible('vaultScreen') && app.probe().dekNull, 'still locked after language switch on lock screen');
      // (i) EN 상태에서 정확한 패턴 해제 → 데이터 유지
      assertEq(await app.unlockWithPattern(PAT), true, 'unlock in EN');
      app.skipDoor();
      await waitFor(() => !app.isVisible('doorOverlay'), 3000, 'door skipped en 2');
      await app.sleep(1200);
      clearCooldownOnly(app);
      assert(app.byId('vaultMain').textContent.includes('English Note'), 'note kept across language switch + lock/unlock');
      // (j) 잠금 해제 상태 EN→KO 전환 후에도 데이터 유지
      app.switchTab('security');
      app.clickEl(app.byId('langKoBtn'));
      app.switchTab('notes');
      assert(app.byId('vaultMain').textContent.includes('English Note'), 'note preserved after EN->KO while unlocked');
      assert(app.probe().unlocked, 'still unlocked after EN->KO');
      // (k) 금고 초기화: av_lang 유지(사용자 편의) · 새 금고도 EN
      app.switchTab('security');
      app.clickEl(app.byId('langEnBtn'));
      await waitFor(() => app.byId('resetVaultBtn'), 3000, 'reset button EN');
      app.clickEl(app.byId('resetVaultBtn'));
      await waitFor(() => app.byId('confirmOkBtn'), 3000, 'reset confirm EN');
      assert(!textHasHangul(app.byId('modalRoot')), 'reset confirm modal EN has no Hangul');
      app.clickEl(app.byId('confirmOkBtn'));
      await waitFor(() => app.isVisible('setupScreen'), 5000, 'setup after reset');
      assertEq(app.window.localStorage.getItem('av_lang'), 'en', 'av_lang kept after vault reset (user convenience)');
      assertEq(app.probe().lang, 'en', 'stays EN after vault reset');
      assertEq(app.byId('setupTitle').textContent, 'Draw your unlock pattern', 'setup EN after reset');
      assertEq(app.errors.length, 0, 'no runtime errors during i18n flow');
      // (l) 정적: values-en LockOn · INTERNET 0 · 건너뛰기 0
      const html = fs.readFileSync(HTML_PATH, 'utf8');
      const stringsEn = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/res/values-en/strings.xml'), 'utf8');
      assert(stringsEn.includes('<string name="app_name">LockOn</string>'), 'values-en app_name LockOn');
      assert(stringsEn.includes('<string name="title_activity_main">LockOn</string>'), 'values-en title_activity_main LockOn');
      const manifest = fs.readFileSync(path.join(PROJECT, 'android/app/src/main/AndroidManifest.xml'), 'utf8');
      assert(!manifest.includes('android.permission.') && !/<uses-permission/.test(manifest), 'zero permissions incl. INTERNET (v1.0.7)');
      assert(!html.includes('건너뛰기') && !html.includes('doorSkipBtn') && !html.includes('door-skip'), 'no skip button on door overlay (v1.0.7)');
    } finally { app.cleanup(); }
  });

  /* ---------- 결과 저장 ---------- */
  const summary = '\n========================================\nTOTAL: ' + pass + ' passed, ' + fail + ' failed\n' + resultsLog.join('\n') + '\n';
  console.log(summary);
  if (fail > 0) {
    console.log('FAILURES:\n' + failures.map(f => ' - ' + f).join('\n'));
  }
  fs.writeFileSync(RESULTS_PATH, 'LockOn (락온) v1.0.7 test results @ ' + new Date().toISOString() + '\n' + summary + (fail ? '\nFAILURES:\n' + failures.map(f => ' - ' + f).join('\n') + '\n' : ''));
  process.exit(fail === 0 ? 0 : 1);
}


main().catch(e => { console.error('SUITE CRASH', e); process.exit(2); });
