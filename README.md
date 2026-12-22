# AEGIS VAULT (가칭) — 제로-지식 프라이빗 숨김 금고

- `www/index.html` — 완전 오프라인 단일 HTML 앱 (외부 CDN·외부 요청 0건), **v1.0.2**
  - **첫 화면 = 휴대폰 잠금화면 스타일 3×3 패턴** (계산기 위장 화면·미끼 금고 없음)
    - 최초 실행: 「잠금 해제 패턴을 그려 주세요」(최소 4점) → 「확인을 위해 한 번 더 그려 주세요」 일치 확인 → 금고 생성 → 복구 코드 1회 표시(복사·저장 확인) → `[금고 시작하기]`
    - 이후 실행: 시계·잠금 아이콘·안내 문구가 있는 패턴 해제 화면, 「패턴을 잊으셨나요?」 복구 코드 버튼
    - 패턴 5회 연속 실패 → 5분 일시 잠금(패드 비활성) + 공유 쿨다운(30/120/600초), 복구 코드로 폴백
    - v1.0.0~1.0.1 레거시 금고: 패턴이 있으면 패턴 화면, PIN만 있으면 「이전 버전 금고」 PIN 패드로 1회 연 뒤 보안 탭에서 패턴 등록(PIN 헤더는 정리). 레거시 위장(kindId=`decoy`) 헤더·레코드는 영구 무시
  - **제로-지식 암호화**: 랜덤 256-bit DEK를 패턴 KEK·복구 코드 KEK가 각각 래핑(별도 랜덤 16바이트 salt + PBKDF2-HMAC-SHA256 310,000회 + AES-256-GCM, 헤더·아이템마다 12바이트 랜덤 IV). 패턴 원문·해시, 복구 코드, 평문은 어떤 저장소에도 기록하지 않음
  - 보안 탭: 패턴 변경(2회 그리기), 패턴 선 숨기기 토글, 복구 코드 재발급(기존 코드 즉시 무효화·1회 표시·복사), 자동 잠금(30초/1분/3분), 연속 10회 실패 자동 소거 옵션, 침입 로그, 암호화 백업(`.aegisvault`), 금고 초기화
  - `FLAG_SECURE`(화면 캡처·최근 앱 썸네일 차단), `INTERNET` 권한 0개, `allowBackup=false`
- `capacitor.config.json` — appId `com.aegisvault.app`, appName `계산기` (기존 설치 덮어쓰기 호환을 위해 표시 이름은 유지)
- `android/app/src/main/java/com/aegisvault/app/MainActivity.java` — `FLAG_SECURE` 적용
- APK 빌드: `HOME=/workspace/.toolchain/home` + `.toolchain` JDK/Android SDK/Gradle 캐시 사용 (debug 키스토어 지문 `b071b6ef…c0b8a285`)
- 릴리스 APK: `apk/stealth-vault-v1.0.2.apk` (`versionCode 3`, `versionName "1.0.2"`)
