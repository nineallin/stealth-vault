# AEGIS VAULT 자동 보안·기능 테스트

- `run-tests.js` — 10개 그룹 / 267개 단언 (계산기, PBKDF2+AES-256-GCM 저장소 평문 부재, 잘못된 PIN·쿨다운·침입 로그·자폭, 미끼 금고 격리·복구 코드·PIN 변경, 자동 잠금, XSS, 암호화 백업 복원, Android FLAG_SECURE·APK 서명·해시)
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 310,000회/AES-GCM) + fake-indexeddb 하네스
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```
  cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt` — **267 passed, 0 failed**
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**
