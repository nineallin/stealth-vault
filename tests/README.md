# AEGIS VAULT 자동 보안·기능 테스트

- `run-tests.js` — 15개 그룹 / 465개 단언 (v1.0.0 267개 + v1.0.1 패턴 잠금 198개)
  - 1~7: 계산기, PBKDF2(310,000)+AES-256-GCM 저장소 평문 부재, 잘못된 PIN·쿨다운·침입 로그·자폭, 미끼 금고 격리·복구 코드·PIN 변경, 자동 잠금, XSS, 암호화 백업 복원
  - 8: Android FLAG_SECURE·APK 서명(v1+v2)·패키지/버전(v1.0.1, versionCode 2)·내장 index.html SHA-256 일치
  - 9~11: 3×3 패턴 등록/평문 0바이트, `=` 길게 누르기·비밀 수식 트리거, 패턴 드래그 복호화, [비밀번호로 풀기] 전환, 패턴 숨기기, 오패턴 5회 → 패턴 일시 잠금·공유 쿨다운·마스터 PIN 폴백, 미끼 금고 별도 패턴·격리, 패턴 변경·삭제
  - 12: 실제 v1.0.0(커밋 96038a9) 금고·암호화 백업 호환(레거시 헤더/암호문 그대로 복호화 후 패턴 등록·백업 복원)
  - 13: 패턴 실패 자폭 카운트 연동(패턴5+PIN5=10회 소거) 및 v1.0.1 정적 보안 검사
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 310,000회/AES-GCM) + fake-indexeddb 하네스(seedLocal/seedIdb 포함)
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```
  cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt` — **465 passed, 0 failed**
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**, signer cert SHA-256 `b071b6ef…` (v1.0.0과 동일 키스토어 → 덮어쓰기 설치 가능)
