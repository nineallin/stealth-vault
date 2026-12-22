package com.aegisvault.app;

import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.ValueCallback;
import android.webkit.WebSettings;
import android.webkit.WebView;

import com.getcapacitor.BridgeActivity;

/**
 * LockOn (락온) — Zero-Knowledge 프라이빗 숨김 금고 (v1.0.3)
 *
 * FLAG_SECURE 를 창에 항상 적용해
 *  - 스크린샷 / 화면 녹화
 *  - 최근 앱 목록(Recents) 미리보기 썸네일
 *  - 화면 미러링 캡처
 * 어디에도 금고 화면이 노출되지 않게 한다.
 *
 * v1.0.3: 금고 문 열림 영상(vault-door-open.mp4)이 사용자 제스처·무음 재시도로
 * 바로 재생될 수 있도록 WebView 의 mediaPlaybackRequiresUserGesture 를 끈다.
 */
public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        applySecureWindow();
        applyMediaPlaybackSettings();
    }

    @Override
    public void onResume() {
        super.onResume();
        applySecureWindow();
        applyMediaPlaybackSettings();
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
