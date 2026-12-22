# LockOn (락온) v1.0.3 자동 보안·기능 테스트

- `run-tests.js` — 20개 그룹 / v1.0.3 전수 단언 653개 (결과는 `test-results.txt`)
  - 1: 최초 실행 첫 화면(시계·잠금 아이콘·패턴 설정 2회 확인·최소 4점) → 복구 코드 1회 표시/복사/동의 → `[금고 시작하기]`, 계산기 화면 부재
  - 2: PBKDF2(310,000)+AES-256-GCM 저장소 평문 0바이트(패턴·복구 코드·메모·사진·파일), AES-GCM 변조 감지
  - 3/3b: 오패턴 거부·쿨다운(5/7/9회)·5회 연속 패턴 일시 잠금·침입 로그(점 개수만)·복구 코드 폴백, 자폭 옵션 ON/OFF
  - 4: 복구 코드 오류 거부·열기·재발급(기존 코드 즉시 무효화·복사·1회 표시)
  - 5: 백그라운드·유휴·pagehide 자동 잠금(복구 코드 표시 중 포함) 및 키 폐기
  - 6: XSS 페이로드 무해화(innerHTML/eval/new Function/document.write 0건)
  - 7: 암호화 백업 내보내기·초기화·최초 설정 화면에서 가져오기 복원
  - 8: Android FLAG_SECURE·`hardwareAccelerated`·`setMediaPlaybackRequiresUserGesture(false)`·APK 서명(v1+v2)·패키지/버전(LockOn v1.0.3, versionCode 4)·내장 index.html/미디어 자산 SHA-256 일치
  - 9: 보안 탭 정리(패턴 변경·선 숨기기·복구 코드 재발급·자동 잠금·자폭), 패턴 변경 후 옛 패턴 무효화
  - 10: 5회 실패 일시 잠금 → 복구 코드 폴백 → 새 패턴 재설정 → 새 패턴으로 해제
  - 11a: v1.0.1 금고(패턴·PIN·위장 금고 포함) 호환 — 위장 패턴 무시, 실제 패턴으로만 실제 금고 열림
  - 11b: v1.0.0 PIN 금고 마이그레이션 — 기존 PIN으로 열기 → 패턴 등록(PIN 헤더 정리) → 복구 코드 재발급
  - 12: v1.0.3 정적 보안 검사(미끼/계산기/마스터 PIN/비밀 수식 잔재 0, 패턴 평문 저장 금지, 필수 문구·상수)
  - 13: LockOn v1.0.3 브랜드·로고·에셋 — 앱/타이틀/워드마크 `LockOn`/`락온`, 내부 매직·패키지 유지, 전 해상도 런처 아이콘·스플래시 교체, 금고 문 PNG·H.264/AAC faststart MP4·애니메이션 WebP·로고 검증, 스크림/블러/스피너 CSS
  - 14: 금고 생성 최적화 — `KDF_ITERATIONS = 310000` 유지, `Promise.all` 병렬(런타임 deriveKey 최대 동시 2), 골드 스피너 표시·경과 시간 카운터·`requestAnimationFrame → setTimeout(30ms)` 양보, 패턴 해제/오답/복구 코드/패턴 변경/재발급 스피너
  - 14b: 병렬 생성 예외 시 스피너·`setupBusy`·패드 잠금 안전 해제 후 재시도 성공
  - 15a: 금고 문 열림 영상 — 설정 진입·패턴·복구 코드 해제 시 재생, `ended` 페이드, `건너뛰기`, 소리 막힘 `muted=true` 재시도, `play()` 실패 시 WebP 폴백 자동 전환, 잠금 시 즉시 정리
  - 15b: 금고 문 안전 타이머 — `ended`/건너뛰기 없이 5.8초 후 자동 전환(WebP 5초 애니메이션 폴백)
  - 16: v1.0.2 금고(헤더·암호문·settings) 호환 — 같은 패턴·복구 코드로 열기·메모 복호화
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 310,000회/AES-GCM) + fake-indexeddb 하네스
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```bash
  cp tests/harness.js tests/run-tests.js /workspace/tmp/aegisvault/harness/ && cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt` — **653 passed, 0 failed**
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**, signer cert SHA-256 `b071b6ef…c0b8a285` (v1.0.0~v1.0.2와 동일 키스토어 → 덮어쓰기 설치 가능)
- 참고: 이 환경에는 headless Chrome/Chromium 바이너리가 없어 실제 브라우저 스크린샷 검증은 수행하지 못했고, jsdom 실 DOM + 실제 WebCrypto로 대체 검증함
