# LockOn (락온) v1.0.4 자동 보안·기능 테스트

- `run-tests.js` — 22개 그룹 / v1.0.4 전수 단언 **746개** (결과는 `test-results.txt`)
  - 1: 최초 실행 첫 화면(시계·잠금 아이콘·최소 6점 패턴 2회 확인·5점 거부·"복구 코드가 없어…" 고지) → 복구 코드 화면 없이 바로 금고 생성 → 금고 문 열림 영상, 단일 600,000회·기기 바인딩 헤더, 독립 HMAC+PBKDF2 검증
  - 2: PBKDF2(600,000)+Keystore 기기 바인딩+AES-256-GCM 저장소 평문 0바이트(패턴·메모·사진·파일), SAF 저장 브리지 다운로드, AES-GCM 변조 감지, 잠금 시 DEK 초기화
  - 3/3b/3c: 6점 미만 거부·오패턴 지수 쿨다운(5회 30초·7회 5분·9회 30분)·침입 로그(점 개수만)·성공 시 초기화, 10회째 자동 소거 ON/OFF
  - 4: 복구 코드 완전 제거 정적·런타임 검사(UI·함수·헤더·저장 키 잔재 0, 고지 문구·상수 존재)
  - 5: visibilitychange·Android onPause/onStop(`__aegisNativeAutoLock`)·유휴 타임아웃·pagehide 자동 재잠금 + DEK/캐시/DOM 즉시 초기화, 파일 선택기·취소 오잠금 방지(`pickerGuardUntil`/`pendingLockAfterPicker`)
  - 6: XSS 페이로드 무해화(innerHTML/eval/new Function/document.write 0건)
  - 7: 암호화 백업(.aegisvault v2, version 2·600,000회·binding 헤더) SAF 내보내기 → 초기화 → 최초 설정 화면에서 가져오기 복원(같은 기기 pepper)
  - 8: Android 정적·APK 검증(FLAG_SECURE, LockOnNative Keystore 브리지, HMAC-SHA256, 32바이트 pepper·MODE_PRIVATE 저장, ACTION_CREATE_DOCUMENT SAF 저장, suppressNextAutoLock, onPause/onStop 자동잠금, INTERNET·시스템 권한 0, APK 서명 v1+v2·지문 b071b6ef…·versionCode 5/1.0.4·내장 index/자산 SHA-256·컴파일 dex 브리지 문자열)
  - 9: 보안 탭(패턴 변경·기기 바인딩 배지·선 숨기기·자동 잠금·자폭), 패드 하단(잠금 화면)·보안 탭 선 숨기기 토글 연동, 패턴 변경 5점 거부·6점 교체·옛 패턴 무효화
  - 10: Keystore 기기 바인딩 — 브리지 있으면 HMAC(pepper, pattern)+600,000회, 없으면(`binding:'none'`) graceful fallback 배지·바인딩 금고 차단(실패 카운트 없음)·다른 pepper 거부·브리지 오류 안전 처리 후 재시도
  - 11a: v1.0.3 금고(패턴+복구 코드 헤더, 310,000회) 호환 — 패턴으로 1회 해제 → 복구 코드 헤더 삭제 + 600,000회·기기 바인딩 재포장, 안내 모달, 데이터 유지, 재해제 시 재마이그레이션 없음
  - 11b: v1.0.0 PIN 금고 마이그레이션 — 기존 PIN으로 열기(복구 코드 헤더 삭제 안내) → 5점 거부 → 6점 패턴 등록(PIN 헤더 제거) → 패턴 전용
  - 12: v1.0.4 정적 보안 검사(미끼/계산기/PIN/수식 잔재 0, 패턴 평문 저장 금지, 필수 상수·함수·문구, yieldForPaint)
  - 13: LockOn(락온) 브랜드·로고·금고 문 에셋 유지(워드마크, 전 해상도 아이콘·스플래시, 금고 문 PNG·H.264/AAC faststart MP4·애니메이션 WebP, 스크림/스피너 CSS)
  - 14/14b: KDF 실행 — 600,000회 단일 파생, 골드 스피너·경과 시간·rAF→setTimeout(30ms) 양보, 오답·패턴 변경 스피너, 실패 예외 안전 해제 후 재시도
  - 15a/15b: 금고 문 열림 영상(설정 완료·패턴 해제 재생, ended/skip, 소리 막힘 muted 재시도, video error·play 실패 시 WebP 폴백, 잠금 시 정리), 5.8초 안전 타이머
  - 16: v1.0.3 암호화 백업(.aegisvault v1·310,000회·헤더 2개) 가져오기 → 패턴으로 열기 → 자동 마이그레이션·데이터 복원
  - 17: SAF 파일 저장 브리지 — 파일/사진/백업 payload, 저장 창 중 자동 재잠금 예외·귀환 후 재잠금, 취소/실패 처리, 브리지 없는 환경 anchor 폴백
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 600,000회/AES-GCM) + fake-indexeddb + Android Keystore 브리지 목업(`makeNativeBridge`, HMAC-SHA256)
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```bash
  cp tests/harness.js tests/run-tests.js /workspace/tmp/aegisvault/harness/ && cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt` — **746 passed, 0 failed**
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**, signer cert SHA-256 `b071b6ef…c0b8a285` (v1.0.0~v1.0.3와 동일 키스토어 → 덮어쓰기 설치 가능)
- APK: `apk/lockon-v1.0.4.apk` (9,361,590 bytes, SHA-256 `6535050cd5721d30b2a86505ea4be182c6cbf82e2f97cb001c4751c1d73468f3`)
- 참고: 이 환경에는 에뮬레이터/실기기·headless Chrome 바이너리가 없어 Keystore 실동작·SAF 저장 창·실기기 60만 회 체감 속도는 jsdom 목업 + 정적/컴파일 검증으로 대체했고, 실기기 확인 항목으로 보고한다.
