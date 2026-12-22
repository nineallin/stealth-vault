# LockOn (락온) v1.0.5 자동 보안·기능 테스트

- `run-tests.js` — 24개 그룹 / v1.0.5 전수 단언 **932개** (결과는 `test-results.txt`)
  - 1: 최초 실행 첫 화면(시계·잠금 아이콘·최소 6점 패턴 2회 확인·5점 거부·"복구 코드가 없어…" 고지) → 금고 생성 → 금고 문 열림 영상, 단일 600,000회·기기 바인딩 헤더, 독립 HMAC+PBKDF2 검증
  - 2: PBKDF2(600,000)+Keystore 기기 바인딩+AES-256-GCM 저장소 평문 0바이트(패턴·메모·사진·파일), SAF 저장 브리지 다운로드, AES-GCM 변조 감지, 잠금 시 DEK 초기화
  - 3/3b/3c: 6점 미만 거부·오패턴 지수 쿨다운(5회 30초·7회 5분·9회 30분)·침입 로그(점 개수만)·성공 시 초기화, 10회째 자동 소거 ON/OFF
  - 4: 복구 코드 완전 제거 정적·런타임 검사(UI·함수·헤더·저장 키 잔재 0, 고지 문구·상수 존재)
  - 5: visibilitychange·Android onPause/onStop(`__aegisNativeAutoLock`)·유휴 타임아웃·pagehide 자동 재잠금 + DEK/캐시/DOM 즉시 초기화, 파일 선택기·취소 오잠금 방지
  - 6: XSS 페이로드 무해화(innerHTML/eval/new Function/document.write 0건)
  - 7: 암호화 백업(.aegisvault v2) SAF 내보내기 → 초기화 → 최초 설정 화면에서 가져오기 복원(같은 기기 pepper)
  - 8: Android 정적·APK 검증(FLAG_SECURE, LockOnNative 브리지, HMAC-SHA256, ACTION_CREATE_DOCUMENT, suppressNextAutoLock, onPause/onStop, INTERNET·시스템 권한 0, 서명 v1+v2·지문 b071b6ef…, versionCode 6/1.0.5, 내장 index/자산 SHA-256, dex에 VaultBlobCipher·lockon.local·LKB1·setSessionKey·lockSession·pickImportBlob·exportBlob·deleteBlob·wipeBlobs 포함)
  - 9: 보안 탭(패턴 변경·기기 바인딩 배지·선 숨기기·자동 잠금·자폭), 패드 하단 선 숨기기 토글 연동, 패턴 변경 5점 거부·6점 교체·옛 패턴 무효화
  - 10: Keystore 기기 바인딩 — 브리지 있으면 HMAC(pepper, pattern)+600,000회, 없으면 graceful fallback, 다른 pepper 거부, 브리지 오류 안전 처리
  - 11a/11b: v1.0.3(패턴+복구 코드 헤더, 310,000회) / v1.0.0 PIN 금고 마이그레이션
  - 12: v1.0.5 정적 보안 검사(위장/미끼/계산기 잔재 0, 패턴 평문 저장 금지, 필수 상수·함수·문구, LS 키 8종)
  - 13: LockOn(락온) v1.0.5 브랜드·로고·금고 문 에셋 유지(전 해상도 아이콘·스플래시, PNG·mp4 faststart·애니메이션 WebP, 스크림/스피너 CSS)
  - 14/14b: KDF 실행 — 600,000회 단일 파생, 골드 스피너·경과 시간·rAF→setTimeout(30ms) 양보, 예외 시 안전 해제 후 재시도
  - 15a/15b: 금고 문 열림 영상(설정·해제 재생, ended/skip, muted 재시도, WebP 폴백, 5.8초 안전 타이머, 잠금 시 정리)
  - 16: v1.0.3 암호화 백업(.aegisvault v1·310,000회·헤더 2개) 가져오기 → 자동 마이그레이션·데이터 복원
  - 17: SAF 파일 저장 브리지 — 파일/사진/백업 payload, 저장 창 중 자동 재잠금 예외·귀환 후 재잠금, 취소/실패, 브리지 없는 환경 anchor 폴백
  - **18 (v1.0.5)**: `VaultBlobCipher` JVM 실측 — javac+java로 순수 Java 클래스를 실행해 5MB+123(6청크) 왕복, 11개 임의 오프셋 Range 슬라이스(청크 경계 교차), 잘못된 키 거부, 변조된 암호문/태그 실패+청크 독립성, 헤더 nonce/chunkSize/magic 변조 실패, 경계 크기(0/1/15/16/1MB±1/2MB), `.lck` 평문 0바이트 검색, 용량 한도 초과 abort, 64KB 커스텀 청크 검증 (`tests/vaultblobcipher-jvm.txt`)
  - **19 (v1.0.5)**: Android/JS 정적 검사 — `VaultBlobCipher` 순수 Java(android import 0), `LockOnBlobStore`(lockon.local·vault_blobs·ACTION_OPEN/CREATE_DOCUMENT·openInputStream/OutputStream·206 Partial Content·Content-Range·403 Forbidden·Arrays.fill(key,0)·StatFs·진행률/결과 콜백·setSuppressAutoLock), `LockOnWebViewClient`(BridgeWebViewClient 앞단 가로채기), MainActivity 브리지 메서드·onPause/onStop lockSession, Manifest 권한 0, 영상 탭·CSP media-src·BLOB_HOST·15MB·QUOTA_CONFIG·blobKey 암호화 settings
  - **20 (v1.0.5)**: 영상 탭(5탭)·세션 키 = 암호화 settings.blobKey·네이티브 스트리밍 가져오기(maxBytes=남은 무료 한도)·진행률(33%→100%)·암호화 메타데이터 저장(IDB에 영상 바이트 0)·금고 내 재생(`https://lockon.local/blob/{id}?mime=video%2Fmp4` controls+playsinline)·스트리밍 내보내기·백그라운드 잠금 시 pause()+src 제거+lockSession+blobKey 0 초기화·삭제 시 deleteBlob
  - **21 (v1.0.5)**: 무료 100MB 한도 — 79%까지 배너 없음·80% 예고 배너(닫기 세션 유지)·100% 도달 배너·한도 도달에서도 메모 추가/기존 영상 재생·다운로드 가능·100% 추가 차단+Pro 모달(테스트 모드·가격·평생 무료 명시)·테스트용 Pro 활성화/비활성화 토글(`av_pro`)·Pro 중 maxBytes 0·quota_exceeded 초과 모달·남은 한도 내 소형 파일 허용
  - **22 (v1.0.5)**: 브리지 없는 환경(미니앱·브라우저) — 안드로이드 전용 안내 배지·대용량 파일 버튼 없음·보안 탭 폴백 안내·15MB 이하 소형 영상 IndexedDB 저장+ObjectURL 재생·모달 닫기 시 ObjectURL 해제·15MB 초과 거부·사용량 표시
  - **23 (v1.0.5)**: 저장 공간 표시(StatFs 응답 free/used/blobCount)·가져오기 취소/실패/locked 반환·취소 후 guard 해제·금고 잠긴 사이 도착한 OK 결과 deleteBlob 폐기·대용량 파일 스트리밍(#fabLargeBtn)·내보내기 not_found/locked·초기화 시 wipeBlobs+av_pro 제거
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 600,000회/AES-GCM) + fake-indexeddb + Android Keystore/blob 브리지 목업(`makeNativeBridge`)
- `java/VaultBlobCipherTest.java` — `VaultBlobCipher` JVM 실측 테스트 (Android 의존성 0)
- `vaultblobcipher-jvm.txt` — JVM 실측 결과 **33 passed, 0 failed**
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```bash
  cp tests/harness.js tests/run-tests.js /workspace/tmp/aegisvault/harness/ && cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt` — **932 passed, 0 failed**
- JVM 단독 실행:
  ```bash
  export JAVA_HOME=/workspace/.toolchain/jdk PATH=/workspace/.toolchain/jdk/bin:$PATH
  javac -d /workspace/tmp/lktest android/app/src/main/java/com/aegisvault/app/VaultBlobCipher.java tests/java/VaultBlobCipherTest.java
  java -cp /workspace/tmp/lktest VaultBlobCipherTest
  ```
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**, signer cert SHA-256 `b071b6ef…c0b8a285` (v1.0.0~v1.0.4와 동일 키스토어 → 덮어쓰기 설치 가능)
- APK: `apk/lockon-v1.0.5.apk` (9,389,221 bytes, SHA-256 `71e748e316cabe1dc5c93ec18b1a082ea501f9a7632b0ce3fa888a0506ad32f4`)
- 참고: 이 환경에는 에뮬레이터/실기기·headless Chrome 바이너리가 없어 Keystore 실동작·SAF 선택기·WebView `shouldInterceptRequest` 실재생(206 Range)은 jsdom 목업 + JVM 실측 + 정적/컴파일 검증으로 대체했고, 실기기 확인 항목으로 보고한다.
