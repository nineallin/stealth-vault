package com.aegisvault.app;

import android.os.Bundle;
import android.view.WindowManager;
import android.webkit.ValueCallback;

import com.getcapacitor.BridgeActivity;

/**
 * AEGIS VAULT (가칭) — 계산기 위장 Zero-Knowledge 금고
 *
 * FLAG_SECURE 를 창에 항상 적용해
 *  - 스크린샷 / 화면 녹화
 *  - 최근 앱 목록(Recents) 미리보기 썸네일
 *  - 화면 미러링 캡처
 * 어디에도 금고 화면이 노출되지 않게 한다.
 */
public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Android 네이티브 캡처 차단 (스크린샷·화면 녹화·최근 앱 썸네일)
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );
    }

    @Override
    public void onResume() {
        super.onResume();
        // WebView 재개 시에도 FLAG_SECURE 가 유지되도록 재확인
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );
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
