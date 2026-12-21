# AEGIS VAULT (가칭) — 계산기 위장 프라이빗 숨김 금고

- `www/index.html` — 완전 오프라인 단일 HTML 앱 (외부 CDN·외부 요청 0건)
  - 계산기 위장 화면 + PBKDF2-HMAC-SHA256(310,000회) + AES-256-GCM 제로-지식 금고
  - 미끼 금고(Duress PIN), 침입 로그, 지수 쿨다운, 자동 잠금, 자폭 옵션, 암호화 백업
- `capacitor.config.json` — appId `com.aegisvault.app`, appName `계산기`
- `android/app/src/main/java/com/aegisvault/app/MainActivity.java` — `FLAG_SECURE` 적용
- APK 빌드: `HOME=/workspace/.toolchain/home` + `.toolchain` JDK/Android SDK/Gradle 캐시 사용
