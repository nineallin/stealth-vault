# LockOn (락온) v1.0.7 자동 보안·기능 테스트

- `run-tests.js` — 30개 그룹 / v1.0.7 전수 단언 **1154개** (결과는 `test-results.txt`)
  - 1: 최초 실행 첫 화면(시계·잠금 아이콘·최소 6점 패턴 2회 확인·5점 거부·"복구 코드가 없어…" 고지) → 금고 생성 → 금고 문 열림 영상, 단일 600,000회·기기 바인딩 헤더, 독립 HMAC+PBKDF2 검증
  - 2: PBKDF2(600,000)+Keystore 기기 바인딩+AES-256-GCM 저장소 평문 0바이트(패턴·메모·사진·파일), SAF 저장 브리지 다운로드, AES-GCM 변조 감지, 잠금 시 DEK 초기화, LS 키 5종(`av_lang` 포함 · 비밀 정보 없음)
  - 3/3b/3c: 6점 미만 거부·오패턴 지수 쿨다운(5회 30초·7회 5분·9회 30분)·침입 로그(점 개수만)·성공 시 초기화, 10회째 자동 소거 ON/OFF
  - 4: 복구 코드 완전 제거 정적·런타임 검사(UI·함수·헤더·저장 키 잔재 0, 고지 문구·상수 존재)
  - 5: visibilitychange·Android onPause/onStop(`__aegisNativeAutoLock`)·유휴 타임아웃·pagehide 자동 재잠금 + DEK/캐시/DOM 즉시 초기화, 파일 선택기·취소 오잠금 방지
  - 6: XSS 페이로드 무해화(innerHTML/eval/new Function/document.write 0건)
  - 7: 암호화 백업(.aegisvault v2) SAF 내보내기 → 초기화 → 최초 설정 화면에서 가져오기 복원(같은 기기 pepper)
  - 8: Android 정적·APK 검증(FLAG_SECURE, LockOnNative 브리지, HMAC-SHA256, ACTION_CREATE_DOCUMENT, suppressNextAutoLock, onPause/onStop, INTERNET·시스템 권한 0, 서명 v1+v2·지문 b071b6ef…, versionCode 7/1.0.6, 내장 index/자산 SHA-256, dex에 VaultBlobCipher·lockon.local·LKB1·setSessionKey·lockSession·pickImportBlob·exportBlob·deleteBlob·wipeBlobs 포함)
  - 9: 보안 탭(패턴 변경·기기 바인딩 배지·선 숨기기·자동 잠금·자폭), 패드 하단 선 숨기기 토글 연동, 패턴 변경 5점 거부·6점 교체·옛 패턴 무효화
  - 10: Keystore 기기 바인딩 — 브리지 있으면 HMAC(pepper, pattern)+600,000회, 없으면 graceful fallback, 다른 pepper 거부, 브리지 오류 안전 처리
  - 11a/11b: v1.0.3(패턴+복구 코드 헤더, 310,000회) / v1.0.0 PIN 금고 마이그레이션
  - 12: v1.0.7 정적 보안 검사(위장/미끼/계산기 잔재 0, 패턴 평문 저장 금지, 필수 상수·함수·문구, LS 키 10종 — `av_lang` 추가, i18n 헬퍼·슬로건·영문 보안 용어·`documentElement.lang` 동기화)
  - 13: LockOn(락온) v1.0.6 브랜드·로고·금고 문 에셋 유지(전 해상도 아이콘·스플래시, PNG·mp4 faststart·애니메이션 WebP, 스크림/스피너 CSS) + **금고 문 영상 스킵 버튼 완전 제거 검증**(doorOverlay 안 `<button>` 0개, `doorSkipBtn`·`.door-skip`·`건너뛰기` 문구 잔재 0)
  - 14/14b: KDF 실행 — 600,000회 단일 파생, 골드 스피너·경과 시간·rAF→setTimeout(30ms) 양보, 예외 시 안전 해제 후 재시도
  - 15a/15b: 금고 문 열림 영상(설정·해제 재생, ended, muted 재시도, WebP 폴백, 5.8초 안전 타이머, 잠금 시 정리) — **v1.0.6: 오버레이에 스킵 버튼 없음**, 하드웨어 뒤로가기(`__aegisBack`)로만 닫힘
  - 16: v1.0.3 암호화 백업(.aegisvault v1·310,000회·헤더 2개) 가져오기 → 자동 마이그레이션·데이터 복원
  - 17: SAF 파일 저장 브리지 — 파일/사진/백업 payload, 저장 창 중 자동 재잠금 예외·귀환 후 재잠금, 취소/실패, 브리지 없는 환경 anchor 폴백
  - **18 (v1.0.5)**: `VaultBlobCipher` JVM 실측 — javac+java로 순수 Java 클래스를 실행해 5MB+123(6청크) 왕복, 11개 임의 오프셋 Range 슬라이스(청크 경계 교차), 잘못된 키 거부, 변조된 암호문/태그 실패+청크 독립성, 헤더 nonce/chunkSize/magic 변조 실패, 경계 크기(0/1/15/16/1MB±1/2MB), `.lck` 평문 0바이트 검색, 용량 한도 초과 abort, 64KB 커스텀 청크 검증 (`tests/vaultblobcipher-jvm.txt`)
  - **19 (v1.0.6)**: Android/JS 정적 검사 — `VaultBlobCipher` 순수 Java(android import 0), `LockOnBlobStore`(lockon.local·vault_blobs·ACTION_OPEN/CREATE_DOCUMENT·openInputStream/OutputStream·206 Partial Content·Content-Range·403 Forbidden·Arrays.fill(key,0)·StatFs·진행률/결과 콜백·setSuppressAutoLock), `LockOnWebViewClient`(BridgeWebViewClient 앞단 가로채기), MainActivity 브리지 메서드·onPause/onStop lockSession, Manifest 권한 0, 영상 탭·CSP media-src·BLOB_HOST·15MB·`QUOTA_CONFIG`(mode trial·trialDays 30·trialWarnDays 7·weeklyDays 7·₩3,900/$2.99·₩29,900/$33·주간권 약 7.7회)·trial/pass 헬퍼·billing 고지·blobKey 암호화 settings
  - **20 (v1.0.5)**: 영상 탭(5탭)·세션 키 = 암호화 settings.blobKey·네이티브 스트리밍 가져오기(maxBytes=0, trial 모드)·진행률(33%→100%)·암호화 메타데이터 저장(IDB에 영상 바이트 0)·금고 내 재생(`https://lockon.local/blob/{id}?mime=video%2Fmp4` controls+playsinline)·스트리밍 내보내기·백그라운드 잠금 시 pause()+src 제거+lockSession+blobKey 0 초기화·삭제 시 deleteBlob
  - **21 (v1.0.6)**: 30일 무료 체험 — 최초 금고 생성 시 `av_trial.startAt` 기록(D-30)·D-30~D-8 방해 배너 없음(150MB 영상도 maxBytes 0으로 제한 없음)·보안 탭 `BILLING · 무료 체험 · 이용권` 카드(배지 `무료 체험 D-30`·상태 문구·암호화 저장소 사용량·StatFs·가격 `₩3,900 ($2.99)`/`₩29,900 ($33 글로벌 기준)`·주간권 약 7.7회·고지·시뮬레이션 버튼 5종)·D-5 예고 배너(`무료 체험이 5일 남았어요 · 종료 후에도 기존 파일은 평생 무료 열람`)·닫기 세션 유지·이용권 안내 모달·만료 배너·만료 후 메모/기존 영상 재생·다운로드·삭제 허용·영상/사진/파일/대용량 FAB 모두 선택기 없이 이용권 선택 모달(두 선택지·추천 태그·테스트 모드 고지·`테스트용 주간 패스 활성화`/`테스트용 평생권 활성화` 버튼)·닫기 무변화·주간 패스 7일(=`until-since`) 카운트다운 D-7 배너/배지·maxBytes 0·평생권 만료 없음(until 0)·배너 없음·평생권 해제 후 만료 복귀·다시 차단
  - **22 (v1.0.5)**: 브리지 없는 환경(미니앱·브라우저) — 안드로이드 전용 안내 배지·대용량 파일 버튼 없음·보안 탭 폴백 안내·15MB 이하 소형 영상 IndexedDB 저장+ObjectURL 재생·모달 닫기 시 ObjectURL 해제·15MB 초과 거부·사용량 표시
  - **23 (v1.0.5)**: 저장 공간 표시(StatFs 응답 free/used/blobCount)·가져오기 취소/실패/locked 반환·취소 후 guard 해제·금고 잠긴 사이 도착한 OK 결과 deleteBlob 폐기·대용량 파일 스트리밍(#fabLargeBtn)·내보내기 not_found/locked·초기화 시 wipeBlobs+av_pro·av_trial 제거
  - **24 (v1.0.6)**: 경계·만료 — D-8 무배너/D-7 배너(경계 exact)·D-7에서도 200MB 추가 허용(maxBytes 0)·주간 패스 만료(`until` 과거) 후 추가 차단+「주간 패스가 만료되었습니다」 모달·모달에서 평생권 활성화 → 체험 100일 전이어도 500MB 추가 가능·v1.0.5 금고 업그레이드(av_trial 없음) 첫 해제 시 startAt 기록(D-30)·체험 초기화(D-30)·금고 초기화 시 av_trial/av_pro 삭제+새 금고 D-30 재시작·Manifest INTERNET 0·기본 mode trial
  - **25 (v1.0.7) KO/EN 전면 다국어**: `navigator.language` 자동 감지(`ko-KR`/`ko` → ko, `en-US`/`en-GB`/`ja-JP` → en) + 첫 부팅 `av_lang` 기록 + `documentElement.lang` 동기화 · 셋업 우상단 `KO | EN` 토글(`av_lang` 저장·제목/안내/고지/복원 버튼·최소 6점 오류 영문 전환) · EN으로 금고 생성 → 탭 5개(Notes/Photos/Videos/Files/Security)·4탭 빈 상태·FAB 영문 · 보안 탭 영문(한글 잔재 0)·`$2.99`/`$33`(₩ 없음)·`7-day one-time pass`/`One-time · Lifetime`·`Android Keystore Binding`/`PBKDF2-SHA256 (600,000 rounds)`/`No Recovery Code — Pattern Only`/`AES-256-GCM Chunk Streaming` · 메모 추가 후 보안 탭에서 KO 전환 → 재잠금 없음·데이터 유지·즉시 KO 재렌더(₩ 가격 복귀) · 체험 만료 시뮬레이션 → 영문 만료 배너 + 이용권 모달 EN($2.99/$33, `Zero Internet Permission`, 한글 0) · 주간 패스 배너 EN · 잠금 화면 KO→오답→EN 토글 시 오류 메시지 즉시 `Incorrect pattern`·잠금 유지 · EN 상태에서 정확한 패턴 해제 후 데이터 유지 · EN→KO 전환 후 데이터 유지 · 금고 초기화 후에도 `av_lang` 유지(EN 셋업) · `values-en/strings.xml` `LockOn` · INTERNET 0 · 건너뛰기 버튼 0
- `harness.js` — jsdom(실 DOM) + Node WebCrypto(실제 PBKDF2 600,000회/AES-GCM) + fake-indexeddb + Android Keystore/blob 브리지 목업(`makeNativeBridge`). `bootApp({ lang })`로 기기 언어를 지정(기본 `ko-KR`)
- `java/VaultBlobCipherTest.java` — `VaultBlobCipher` JVM 실측 테스트 (Android 의존성 0)
- `vaultblobcipher-jvm.txt` — JVM 실측 결과 **33 passed, 0 failed**
- 실행 위치: `/workspace/tmp/aegisvault/harness` (jsdom·fake-indexeddb 설치됨)
  ```bash
  cp tests/harness.js tests/run-tests.js /workspace/tmp/aegisvault/harness/ && cd /workspace/tmp/aegisvault/harness && PATH=/workspace/.toolchain/node/bin:$PATH node run-tests.js
  ```
- 결과: `test-results.txt` — **1154 passed, 0 failed**
- JVM 단독 실행:
  ```bash
  export JAVA_HOME=/workspace/.toolchain/jdk PATH=/workspace/.toolchain/jdk/bin:$PATH
  javac -d /workspace/tmp/lktest android/app/src/main/java/com/aegisvault/app/VaultBlobCipher.java tests/java/VaultBlobCipherTest.java
  java -cp /workspace/tmp/lktest VaultBlobCipherTest
  ```
- 서명 검증: `apksigner.txt` — **Verifies (v1+v2)**, signer cert SHA-256 `b071b6ef…c0b8a285` (v1.0.0~v1.0.5와 동일 키스토어 → 덮어쓰기 설치 가능)
- APK: `apk/lockon-v1.0.7.apk` (9,405,316 bytes, SHA-256 `21e7eaee07bb616e3a207fe756931cd332814c605e1117a40ec26e1e2753f33e`) · `versionCode 8`, `versionName "1.0.7"`
- 참고: 이 환경에는 에뮬레이터/실기기·headless Chrome 바이너리가 없어 Keystore 실동작·SAF 선택기·WebView `shouldInterceptRequest` 실재생(206 Range)은 jsdom 목업 + JVM 실측 + 정적/컴파일 검증으로 대체했고, 실기기 확인 항목으로 보고한다.
