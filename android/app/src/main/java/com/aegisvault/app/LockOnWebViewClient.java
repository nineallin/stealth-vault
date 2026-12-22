package com.aegisvault.app;

import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;

import com.getcapacitor.Bridge;
import com.getcapacitor.BridgeWebViewClient;

/**
 * LockOn v1.0.5 — Capacitor BridgeWebViewClient 앞단에서 로컬 가상 호스트
 * https://lockon.local/blob/{id} 요청만 가로채 암호화 청크를 Range 로 스트리밍 복호화한다.
 * 외부 네트워크 연결은 0건이며 INTERNET 권한이 필요 없다. 그 외 요청은 Capacitor 로컬 서버로 그대로 넘긴다.
 */
public class LockOnWebViewClient extends BridgeWebViewClient {

    private final LockOnBlobStore blobStore;

    public LockOnWebViewClient(Bridge bridge, LockOnBlobStore blobStore) {
        super(bridge);
        this.blobStore = blobStore;
    }

    @Override
    public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
        try {
            if (blobStore != null) {
                WebResourceResponse local = blobStore.interceptRequest(request);
                if (local != null) return local;
            }
        } catch (Throwable ignored) {
        }
        return super.shouldInterceptRequest(view, request);
    }
}
