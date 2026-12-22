package com.aegisvault.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebSettings;
import android.webkit.WebView;

import com.getcapacitor.BridgeActivity;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * LockOn (락온) — Zero-Knowledge 프라이빗 숨김 금고 (v1.0.4 · 패턴 전용 · Keystore 기기 바인딩)
 *
 * 1) FLAG_SECURE 를 창에 항상 적용해 스크린샷 / 화면 녹화 / 최근 앱 목록(Recents) 미리보기 /
 *    화면 미러링 어디에도 금고 화면이 노출되지 않게 한다.
 * 2) 금고 문 열림 영상(vault-door-open.mp4)이 사용자 제스처 없이 바로 재생되도록
 *    WebView 의 mediaPlaybackRequiresUserGesture 를 끈다.
 * 3) v1.0.4: Android Keystore 기기 바인딩(Pepper) 브리지 {@code window.LockOnNative}
 *    - AndroidKeyStore 에 AES-256-GCM 마스터 키(lockon_device_master_key) 생성 (하드웨어 보안 영역 우선)
 *    - 32바이트 SecureRandom 기기 비밀값(pepper)을 생성해 그 키로 암호화해 앱 전용
 *      SharedPreferences(MODE_PRIVATE) 에 저장 (encrypted_pepper + pepper_iv)
 *    - JS 에는 HMAC-SHA256(pepper, input) 결과(base64)만 돌려주고 pepper 원본은 절대 JS로 내보내지 않는다
 *    - INTERNET 권한 없음 (완전 오프라인)
 * 4) v1.0.4: 금고 파일 다운로드 저장 브리지
 *    - ACTION_CREATE_DOCUMENT (SAF) 로 저장 위치를 선택받아 복호화된 바이트를 기록한다.
 *      저장소 권한·INTERNET 권한 모두 불필요. Intent 가 떠 있는 동안 자동 재잠금을 예외 처리한다.
 * 5) v1.0.4: onPause()/onStop() 시 WebView 에 즉시 자동 재잠금을 지시한다
 *    (파일 선택기·SAF 저장 Intent 중에는 suppressNextAutoLock 로 오잠금을 막는다).
 * 6) v1.0.5: 네이티브 스트리밍 청크 암호화 저장소({@link LockOnBlobStore} +
 *    {@link VaultBlobCipher} + {@link LockOnWebViewClient})
 *    - 대용량 영상·파일을 1MB 청크 AES-256-GCM 으로 getFilesDir()/vault_blobs/{id}.lck 에 스트리밍 저장
 *    - https://lockon.local/blob/{id} 가상 호스트 요청을 shouldInterceptRequest 에서 가로채
 *      Range(임의 위치)만 해당 청크를 복호화해 206 Partial Content 로 금고 안에서 바로 재생
 *    - 잠금/백그라운드 전환(onPause/onStop/lockSession) 시 세션 키를 Arrays.fill(key, 0)으로 0 초기화
 */
public class MainActivity extends BridgeActivity {

    private LockOnBlobStore blobStore;

    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String KEY_ALIAS = "lockon_device_master_key";
    private static final String PREFS_NAME = "lockon_secure_prefs";
    private static final String PREF_PEPPER_CT = "encrypted_pepper";
    private static final String PREF_PEPPER_IV = "pepper_iv";
    private static final int PEPPER_BYTES = 32;
    private static final int GCM_TAG_BITS = 128;
    private static final int REQ_SAVE_DOCUMENT = 60420;
    private static final int MAX_SAVE_BYTES = 32 * 1024 * 1024; // 32MB 안전 상한 (앱 자체 한도: 사진 8MB / 파일 10MB)

    private final Object saveLock = new Object();
    private byte[] pendingSaveBytes = null;
    private volatile boolean suppressNextAutoLock = false;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        applySecureWindow();
        applyMediaPlaybackSettings();
        installBlobStore();
        installNativeBridge();
    }

    @Override
    public void onResume() {
        super.onResume();
        applySecureWindow();
        applyMediaPlaybackSettings();
    }

    @Override
    public void onPause() {
        super.onPause();
        if (suppressNextAutoLock) return;
        if (blobStore != null) blobStore.lockSession();
        notifyJsAutoLock("pause");
    }

    @Override
    public void onStop() {
        super.onStop();
        if (suppressNextAutoLock) return;
        if (blobStore != null) blobStore.lockSession();
        notifyJsAutoLock("stop");
    }

    @Override
    public void onDestroy() {
        if (blobStore != null) {
            try { blobStore.lockSession(); } catch (Throwable ignored) {}
        }
        super.onDestroy();
    }

    private void applySecureWindow() {
        // Android 네이티브 캡처 차단 (스크린샷·화면 녹화·최근 앱 썸네일)
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );
    }

    private void applyMediaPlaybackSettings() {
        if (bridge == null) return;
        WebView webView = bridge.getWebView();
        if (webView == null) return;
        WebSettings settings = webView.getSettings();
        // 사용자 제스처 없이도 금고 문 열림 영상 재생(소리 재생 실패 시 muted 재시도)을 허용
        settings.setMediaPlaybackRequiresUserGesture(false);
    }

    private void installNativeBridge() {
        try {
            if (bridge == null) return;
            WebView webView = bridge.getWebView();
            if (webView == null) return;
            webView.addJavascriptInterface(new LockOnNativeBridge(), "LockOnNative");
        } catch (Throwable t) {
            // 브리지를 설치하지 못하면 JS 는 WebCrypto 600,000회 단독 모드로 동작한다.
        }
    }

    /* ============================================================
     * v1.0.5: 네이티브 스트리밍 청크 암호화 저장소 + lockon.local 가상 호스트
     * ============================================================ */
    private void installBlobStore() {
        try {
            if (bridge == null) return;
            WebView webView = bridge.getWebView();
            if (webView == null) return;
            blobStore = new LockOnBlobStore(new LockOnBlobStore.Host() {
                @Override
                public Activity activity() {
                    return MainActivity.this;
                }

                @Override
                public void setSuppressAutoLock(boolean v) {
                    suppressNextAutoLock = v;
                }

                @Override
                public void startBlobIntent(Intent intent, int requestCode) {
                    startActivityForResult(intent, requestCode);
                }

                @Override
                public void notifyJs(String fnName, String jsonLiteral) {
                    notifyJsJson(fnName, jsonLiteral);
                }
            });
            // Capacitor 로컬 서버(BridgeWebViewClient) 앞단에서 lockon.local/blob/{id} 만 가로챈다.
            bridge.setWebViewClient(new LockOnWebViewClient(bridge, blobStore));
        } catch (Throwable t) {
            blobStore = null;
        }
    }

    private void notifyJsJson(final String fnName, final String jsonLiteral) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    if (bridge == null || bridge.getWebView() == null) return;
                    String js = "(function(){try{if(typeof window." + fnName + "==='function'){window."
                            + fnName + "(" + jsonLiteral + ");}}catch(e){}})()";
                    bridge.getWebView().evaluateJavascript(js, null);
                } catch (Throwable ignored) {
                }
            }
        });
    }

    /* ============================================================
     * Keystore 기기 바인딩 (Pepper) — pepper 원본은 JS로 나가지 않는다
     * ============================================================ */
    private synchronized SecretKey getOrCreateMasterKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            // 하드웨어 보안 영역(StrongBox)이 있는 기기에서는 우선 사용하고, 없으면 일반 Keystore(TEE)로 떨어진다.
            try {
                builder.setIsStrongBoxBacked(true);
                kg.init(builder.build());
                return kg.generateKey();
            } catch (Throwable strongBoxUnavailable) {
                // 아래에서 StrongBox 없이 다시 생성
            }
        }
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }

    private synchronized byte[] getOrCreatePepper() throws Exception {
        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String ctB64 = prefs.getString(PREF_PEPPER_CT, null);
        String ivB64 = prefs.getString(PREF_PEPPER_IV, null);
        SecretKey master = getOrCreateMasterKey();
        if (ctB64 != null && ivB64 != null) {
            byte[] iv = Base64.decode(ivB64, Base64.NO_WRAP);
            byte[] ct = Base64.decode(ctB64, Base64.NO_WRAP);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, master, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return cipher.doFinal(ct);
        }
        // 최초 1회: 32바이트 SecureRandom 기기 비밀값 생성 → Keystore 키로 AES-256-GCM 암호화해 저장
        byte[] pepper = new byte[PEPPER_BYTES];
        new SecureRandom().nextBytes(pepper);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, master);
        byte[] ct = cipher.doFinal(pepper);
        byte[] iv = cipher.getIV();
        boolean ok = prefs.edit()
                .putString(PREF_PEPPER_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
                .putString(PREF_PEPPER_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .commit();
        if (!ok) throw new IllegalStateException("pepper persist failed");
        return pepper;
    }

    private boolean isMasterKeyHardwareBacked() {
        try {
            SecretKey key = getOrCreateMasterKey();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                SecretKeyFactory factory = SecretKeyFactory.getInstance(key.getAlgorithm(), ANDROID_KEYSTORE);
                KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
                return info.isInsideSecureHardware();
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private String hmacSha256Base64(String input) throws Exception {
        byte[] pepper = getOrCreatePepper();
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pepper, "HmacSHA256"));
            byte[] out = mac.doFinal((input == null ? "" : input).getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(out, Base64.NO_WRAP);
        } finally {
            Arrays.fill(pepper, (byte) 0);
        }
    }

    /* ============================================================
     * JS 브리지 (window.LockOnNative)
     * ============================================================ */
    public class LockOnNativeBridge {

        @JavascriptInterface
        public boolean isKeystoreAvailable() {
            try {
                getOrCreatePepper();
                return true;
            } catch (Throwable t) {
                return false;
            }
        }

        @JavascriptInterface
        public String keystoreBindingInfo() {
            try {
                getOrCreatePepper();
                boolean hw = isMasterKeyHardwareBacked();
                return "{\"available\":true,\"algorithm\":\"AES-256-GCM\",\"hmac\":\"HMAC-SHA256\",\"hardwareBacked\":"
                        + (hw ? "true" : "false") + ",\"keyAlias\":\"" + KEY_ALIAS + "\"}";
            } catch (Throwable t) {
                return "{\"available\":false}";
            }
        }

        /**
         * HMAC-SHA256(pepper, input) → base64. pepper 는 Keystore 키로 암호화된 상태에서
         * 이 메서드 안에서만 복호화되고 JS 로 반환되지 않는다.
         */
        @JavascriptInterface
        public String deriveBinding(String input) {
            try {
                return hmacSha256Base64(input);
            } catch (Throwable t) {
                return null;
            }
        }

        /**
         * SAF(ACTION_CREATE_DOCUMENT) 로 저장할 위치를 선택받아 파일을 쓴다.
         * 반환: "started" | "too_large" | "error". 결과는 onActivityResult 후
         * window.__aegisSaveFileResult('ok'|'cancelled'|'error') 로 JS에 알린다.
         */
        @JavascriptInterface
        public String saveDocument(final String filename, final String mime, final String base64Data) {
            try {
                if (base64Data == null) return "error";
                final byte[] data = Base64.decode(base64Data, Base64.DEFAULT);
                if (data == null || data.length == 0) return "error";
                if (data.length > MAX_SAVE_BYTES) {
                    Arrays.fill(data, (byte) 0);
                    return "too_large";
                }
                synchronized (saveLock) {
                    clearPendingSaveLocked();
                    pendingSaveBytes = data;
                }
                final String safeName = (filename == null || filename.trim().isEmpty())
                        ? "lockon-file" : filename.trim();
                final String safeMime = (mime == null || mime.trim().isEmpty())
                        ? "application/octet-stream" : mime.trim();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                            intent.addCategory(Intent.CATEGORY_OPENABLE);
                            intent.setType(safeMime);
                            intent.putExtra(Intent.EXTRA_TITLE, safeName);
                            suppressNextAutoLock = true;
                            startActivityForResult(intent, REQ_SAVE_DOCUMENT);
                        } catch (Throwable t) {
                            suppressNextAutoLock = false;
                            clearPendingSave();
                            notifyJsSaveResult("error");
                        }
                    }
                });
                return "started";
            } catch (Throwable t) {
                suppressNextAutoLock = false;
                clearPendingSave();
                return "error";
            }
        }

        /* ---------- v1.0.5: 스트리밍 청크 암호화 저장소 브리지 ---------- */

        /** 금고 해제 시 JS가 넘긴 32바이트 blobKey(base64)를 네이티브 메모리에만 보관한다. */
        @JavascriptInterface
        public boolean setSessionKey(String base64Key) {
            try {
                return blobStore != null && blobStore.setSessionKey(base64Key);
            } catch (Throwable t) {
                return false;
            }
        }

        /** 잠금/백그라운드 전환 시 세션 키를 즉시 0으로 초기화한다. */
        @JavascriptInterface
        public void lockSession() {
            try {
                if (blobStore != null) blobStore.lockSession();
            } catch (Throwable ignored) {
            }
        }

        @JavascriptInterface
        public boolean hasSessionKey() {
            try {
                return blobStore != null && blobStore.hasSessionKey();
            } catch (Throwable t) {
                return false;
            }
        }

        @JavascriptInterface
        public String getStorageInfo() {
            try {
                return blobStore != null ? blobStore.storageInfoJson() : "{\"available\":false}";
            } catch (Throwable t) {
                return "{\"available\":false}";
            }
        }

        /** ACTION_OPEN_DOCUMENT 로 선택한 대용량 영상/파일을 스트리밍 암호화해 저장한다. */
        @JavascriptInterface
        public String pickImportBlob(String kind, long maxBytes) {
            try {
                return blobStore != null ? blobStore.startImport(kind, maxBytes) : "error";
            } catch (Throwable t) {
                return "error";
            }
        }

        /** ACTION_CREATE_DOCUMENT 로 .lck 를 청크별 복호화 스트리밍 저장한다. */
        @JavascriptInterface
        public String exportBlob(String blobId, String filename, String mime) {
            try {
                return blobStore != null ? blobStore.startExport(blobId, filename, mime) : "error";
            } catch (Throwable t) {
                return "error";
            }
        }

        @JavascriptInterface
        public String deleteBlob(String blobId) {
            try {
                return blobStore != null ? blobStore.deleteBlob(blobId) : "error";
            } catch (Throwable t) {
                return "error";
            }
        }

        @JavascriptInterface
        public String getBlobInfo(String blobId) {
            try {
                return blobStore != null ? blobStore.blobInfoJson(blobId) : "{\"exists\":false}";
            } catch (Throwable t) {
                return "{\"exists\":false}";
            }
        }

        @JavascriptInterface
        public String wipeBlobs() {
            try {
                return blobStore != null ? blobStore.wipeBlobs() : "error";
            } catch (Throwable t) {
                return "error";
            }
        }
    }

    private void clearPendingSaveLocked() {
        if (pendingSaveBytes != null) {
            try { Arrays.fill(pendingSaveBytes, (byte) 0); } catch (Throwable ignored) {}
            pendingSaveBytes = null;
        }
    }

    private void clearPendingSave() {
        synchronized (saveLock) {
            clearPendingSaveLocked();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_SAVE_DOCUMENT) {
            if (blobStore != null && blobStore.isBlobRequest(requestCode)) {
                suppressNextAutoLock = false;
                blobStore.onActivityResult(requestCode, resultCode, data);
            }
            return;
        }
        suppressNextAutoLock = false;
        byte[] bytes;
        synchronized (saveLock) {
            bytes = pendingSaveBytes;
            pendingSaveBytes = null;
        }
        String status = "error";
        try {
            if (resultCode == Activity.RESULT_OK && data != null && data.getData() != null && bytes != null) {
                Uri uri = data.getData();
                OutputStream os = null;
                try {
                    os = getContentResolver().openOutputStream(uri);
                    if (os != null) {
                        os.write(bytes);
                        os.flush();
                        status = "ok";
                    }
                } finally {
                    if (os != null) {
                        try { os.close(); } catch (Throwable ignored) {}
                    }
                }
            } else {
                status = "cancelled";
            }
        } catch (Throwable t) {
            status = "error";
        } finally {
            if (bytes != null) {
                try { Arrays.fill(bytes, (byte) 0); } catch (Throwable ignored) {}
            }
        }
        notifyJsSaveResult(status);
    }

    private void notifyJsAutoLock(final String reason) {
        try {
            if (bridge == null || bridge.getWebView() == null) return;
            String js = "(function(){try{if(typeof window.__aegisNativeAutoLock==='function'){window.__aegisNativeAutoLock('"
                    + reason + "');}}catch(e){}})()";
            bridge.getWebView().evaluateJavascript(js, null);
        } catch (Throwable ignored) {
        }
    }

    private void notifyJsSaveResult(final String status) {
        try {
            if (bridge == null || bridge.getWebView() == null) return;
            String js = "(function(){try{if(typeof window.__aegisSaveFileResult==='function'){window.__aegisSaveFileResult('"
                    + status + "');}}catch(e){}})()";
            bridge.getWebView().evaluateJavascript(js, null);
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onBackPressed() {
        if (bridge != null && bridge.getWebView() != null) {
            bridge.getWebView().evaluateJavascript(
                "(function(){try{if(typeof window.__aegisBack==='function'){return window.__aegisBack()?'1':'0';}}catch(e){}return '1';})()",
                new ValueCallback<String>() {
                    @Override
                    public void onReceiveValue(String value) {
                        boolean handled = value != null && value.indexOf("1") >= 0;
                        if (!handled) {
                            MainActivity.super.onBackPressed();
                        }
                    }
                }
            );
        } else {
            super.onBackPressed();
        }
    }
}
