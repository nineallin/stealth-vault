# AEGIS VAULT (가칭) — 계산기 위장 프라이빗 숨김 금고

- `www/index.html` — 완전 오프라인 단일 HTML 앱 (외부 CDN·외부 요청 0건), v1.0.1
  - 계산기 위장 화면 + PBKDF2-HMAC-SHA256(310,000회) + AES-256-GCM 제로-지식 금고
  - **v1.0.1 3×3 패턴 잠금 해제**: 실제 데이터는 랜덤 256-bit DEK로 암호화하고, 마스터 PIN KEK·복구 코드 KEK에 더해 패턴 KEK(별도 랜덤 salt + PBKDF2 310,000회, 예: `"0-1-2-5-8"`)가 같은 DEK를 한 번 더 래핑. 패턴 원문·해시는 저장하지 않음. v1.0.0 금고/백업은 그대로 호환 복호화.
    - 보안 탭: 패턴 등록/변경/삭제(미끼 금고에도 별도 패턴 등록 가능), 비밀 수식 트리거 설정(솔트 붙은 SHA-256 해시만 저장)
    - 계산기에서 `=` 길게 누르기 또는 비밀 수식+`=` → 잠금 화면: 패턴 패드 기본 표시, `[비밀번호로 풀기]` 전환(마스터 PIN 패드), `패턴 숨기기(선 안 보이기)` 토글
    - 패턴 실패 5회 연속 시 5분간 패턴 일시 잠금(마스터 비밀번호/복구 코드로만 해제), 기존 지수 쿨다운·자폭 카운트와 공유
  - 미끼 금고(Duress PIN), 침입 로그, 지수 쿨다운, 자동 잠금, 자폭 옵션, 암호화 백업
- `capacitor.config.json` — appId `com.aegisvault.app`, appName `계산기`
- `android/app/src/main/java/com/aegisvault/app/MainActivity.java` — `FLAG_SECURE` 적용
- APK 빌드: `HOME=/workspace/.toolchain/home` + `.toolchain` JDK/Android SDK/Gradle 캐시 사용
- 릴리스 APK: `apk/stealth-vault-v1.0.1.apk` (`versionCode 2`, `versionName "1.0.1"`)
