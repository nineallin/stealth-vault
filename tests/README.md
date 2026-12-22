# AEGIS VAULT 자동 보안·기능 테스트 (v1.0.2)

- `run-tests.js` — 14개 그룹 / v1.0.2 전수 단언 (결과는 `test-results.txt`)
  - 1: 최초 실행 첫 화면(시계·잠금 아이콘·패턴 설정 2회 확인·최소 4점) → 복구 코드 1회 표시/복사/동의 → `[금고 시작하기]`, 계산기 화면 부재
  - 2: PBKDF2(310,000)+AES-256-GCM 저장소 평문 0바이트(패턴·복구 코드·메모·사진·파일), AES-GCM 변조 감지
  - 3/3b: 오패턴 거부·쿨다운(5/7/9회)·5회 연속 패턴 일시 잠금·침입 로그(점 개수만)·복구 코드 폴백, 자폭 옵션 ON/OFF
  - 4: 복구 코드 오류 거부·열기·재발급(기존 코드 즉시 무효화·복사·1회 표시)
  - 5: 백그라운드·유휴·pagehide 자동 잠금(복구 코드 표시 중 포함) 및 키 폐기
  - 6: XSS 페이로드 무해화(innerHTML/eval/new Function/document.write 0건)
  - 7: 암호화 백업 내보내기·초기화·최초 설정 화면에서 가져오기 복원
  - 8: Android FLAG_SECURE·APK 서명(v1+v2)·패키지/버전(v1.0.2, versionCode 3)·키스토어 지문·내장 index.html SHA-256 일치
  - 9: 보안 탭 정리(패턴 변경·선 숨기기·복구 코드 재발급·자동 잠금·자폭), 패턴 변경 후 옛 패턴 무효화
  - 10: 5회 실패 일시 잠금 → 복구 코드 폴백 → 새 패턴 재설정 → 새 패턴으로 해제
  - 11a: v1.0.1 금고(패턴·PIN·위장 금고 포함) 호환 — 위장 패턴 무시, 실제 패턴으로만 실제 금고 열림
  - 11b: v1.0.0 PIN 금고 마이그레이션 — 기존 PIN으로 열기 → 패턴 등록(PIN 헤더 정리) → 복구 코드 재발급
  - 12: v1.0.2 정적 보안 검사(미끼/계산기/마스터 PIN/비밀 수식 잔재 0, 패턴 평문 저장 금지, 필수 문구·상수)
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 310,000회/AES-GCM) + fake-indexeddb 하네스
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```
  cp tests/harness.js tests/run-tests.js /workspace/tmp/aegisvault/harness/ && cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt`
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**, signer cert SHA-256 `b071b6ef…` (v1.0.0·v1.0.1과 동일 키스토어 → 덮어쓰기 설치 가능)
