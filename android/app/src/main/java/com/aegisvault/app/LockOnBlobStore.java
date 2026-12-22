package com.aegisvault.app;

import android.app.Activity;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.StatFs;
import android.provider.OpenableColumns;
import android.util.Base64;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * LockOn (락온) v1.0.5 — 네이티브 스트리밍 청크 암호화 저장소(vault_blobs) + 206 Range 로컬 재생 서버.
 *
 *  - 저장 위치: getFilesDir()/vault_blobs/{id}.lck (앱 내부 전용, 외부 갤러리·미디어 스캐너 미노출)
 *  - 포맷/암호화: VaultBlobCipher — 청크(1MB) 단위 AES-256-GCM, 임의 청크(Range) 복호화 지원
 *  - 세션 키: 금고 해제 시 JS가 넘긴 32바이트 blobKey를 메모리에만 보관하고
 *    잠금/백그라운드 전환 시 Arrays.fill(key, 0)으로 즉시 0 초기화 (디스크에 평문 키 0바이트)
 *  - 가져오기: ACTION_OPEN_DOCUMENT → ContentResolver.openInputStream 을 1MB씩 읽으며 스트리밍 암호화
 *  - 내보내기: ACTION_CREATE_DOCUMENT → ContentResolver.openOutputStream 으로 청크별 복호화 스트리밍 기록
 *  - 금고 내 재생: https://lockon.local/blob/{id}?mime=... 가상 호스트(외부 네트워크 0, INTERNET 권한 불필요)
 *    요청을 shouldInterceptRequest 에서 가로채 Range 헤더를 파싱하고 해당 청크만 메모리에서 복호화해
 *    206 Partial Content 로 응답한다. 세션이 잠겨 있으면 403 Forbidden.
 */
public class LockOnBlobStore {

    public static final int REQ_BLOB_IMPORT = 60430;
    public static final int REQ_BLOB_EXPORT = 60431;
    public static final String VIRTUAL_HOST = "lockon.local";
    private static final Pattern BLOB_ID = Pattern.compile("^[a-f0-9]{32}$");
    private static final Pattern SAFE_MIME = Pattern.compile("[^a-zA-Z0-9/+.\\-]");
    private static final String DIR_NAME = "vault_blobs";

    /** MainActivity와의 연결(자동 잠금 예외, Intent 실행, JS 콜백). */
    public interface Host {
        Activity activity();
        void setSuppressAutoLock(boolean v);
        void startBlobIntent(Intent intent, int requestCode);
        void notifyJs(String fnName, String jsonLiteral);
    }

    private final Host host;
    private final File dir;
    private final Object keyLock = new Object();
    private byte[] sessionKey = null;

    private volatile String pendingImportKind = null;
    private volatile String pendingImportId = null;
    private volatile long pendingImportMax = 0L;

    private volatile String pendingExportId = null;
    private volatile String pendingExportName = null;
    private volatile String pendingExportMime = null;

    public LockOnBlobStore(Host host) {
        this.host = host;
        this.dir = new File(host.activity().getFilesDir(), DIR_NAME);
        try {
            if (!dir.exists()) dir.mkdirs();
        } catch (Throwable ignored) {}
    }

    /* ---------- 세션 키 (메모리에만, 잠금 시 0 초기화) ---------- */

    public boolean setSessionKey(String base64Key) {
        if (base64Key == null) return false;
        byte[] k;
        try {
            k = Base64.decode(base64Key, Base64.NO_WRAP);
        } catch (Throwable t) {
            return false;
        }
        if (k == null || k.length != VaultBlobCipher.KEY_SIZE) {
            if (k != null) Arrays.fill(k, (byte) 0);
            return false;
        }
        synchronized (keyLock) {
            if (sessionKey != null) Arrays.fill(sessionKey, (byte) 0);
            sessionKey = k;
        }
        return true;
    }

    public void lockSession() {
        synchronized (keyLock) {
            if (sessionKey != null) {
                Arrays.fill(sessionKey, (byte) 0);
                sessionKey = null;
            }
        }
    }

    public boolean hasSessionKey() {
        synchronized (keyLock) {
            return sessionKey != null;
        }
    }

    private byte[] copyKey() {
        synchronized (keyLock) {
            return sessionKey == null ? null : sessionKey.clone();
        }
    }

    /* ---------- 저장소 정보 ---------- */

    private File blobFile(String blobId) {
        if (blobId == null || !BLOB_ID.matcher(blobId).matches()) return null;
        return new File(dir, blobId + ".lck");
    }

    private static String randomBlobId() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder(32);
        for (int i = 0; i < b.length; i++) {
            sb.append(Character.forDigit((b[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b[i] & 0xF, 16));
        }
        return sb.toString();
    }

    public String storageInfoJson() {
        try {
            JSONObject o = new JSONObject();
            o.put("available", true);
            File filesDir = host.activity().getFilesDir();
            StatFs sf = new StatFs(filesDir.getAbsolutePath());
            o.put("freeBytes", sf.getAvailableBytes());
            o.put("totalBytes", sf.getTotalBytes());
            long used = 0L;
            int count = 0;
            File[] files = dir.listFiles();
            if (files != null) {
                for (int i = 0; i < files.length; i++) {
                    if (files[i].isFile() && files[i].getName().endsWith(".lck")) {
                        used += files[i].length();
                        count++;
                    }
                }
            }
            o.put("vaultUsedBytes", used);
            o.put("blobCount", count);
            o.put("blobBytes", used);
            return o.toString();
        } catch (Throwable t) {
            return "{\"available\":false}";
        }
    }

    public String blobInfoJson(String blobId) {
        try {
            JSONObject o = new JSONObject();
            File f = blobFile(blobId);
            if (f == null || !f.exists()) {
                o.put("exists", false);
                return o.toString();
            }
            RandomAccessFile raf = new RandomAccessFile(f, "r");
            try {
                VaultBlobCipher.Header h = VaultBlobCipher.readHeader(raf);
                o.put("exists", true);
                o.put("size", h.plainSize);
                o.put("chunkSize", h.chunkSize);
                o.put("chunkCount", h.chunkCount());
                o.put("fileBytes", f.length());
            } finally {
                try { raf.close(); } catch (Throwable ignored) {}
            }
            return o.toString();
        } catch (Throwable t) {
            return "{\"exists\":false}";
        }
    }

    public String deleteBlob(String blobId) {
        try {
            File f = blobFile(blobId);
            if (f == null) return "error";
            if (!f.exists()) return "not_found";
            return f.delete() ? "ok" : "error";
        } catch (Throwable t) {
            return "error";
        }
    }

    public String wipeBlobs() {
        try {
            int n = 0;
            File[] files = dir.listFiles();
            if (files != null) {
                for (int i = 0; i < files.length; i++) {
                    if (files[i].isFile() && files[i].delete()) n++;
                }
            }
            return "ok:" + n;
        } catch (Throwable t) {
            return "error";
        }
    }

    /* ---------- 가져오기 (ACTION_OPEN_DOCUMENT → 스트리밍 암호화) ---------- */

    public String startImport(String kind, long maxBytes) {
        if (!hasSessionKey()) return "locked";
        try {
            final String k = "file".equals(kind) ? "file" : "video";
            final String blobId = randomBlobId();
            pendingImportKind = k;
            pendingImportId = blobId;
            pendingImportMax = Math.max(0L, maxBytes);
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("video".equals(k) ? "video/*" : "*/*");
            intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
            host.setSuppressAutoLock(true);
            host.startBlobIntent(intent, REQ_BLOB_IMPORT);
            return "started";
        } catch (Throwable t) {
            pendingImportKind = null;
            pendingImportId = null;
            pendingImportMax = 0L;
            try { host.setSuppressAutoLock(false); } catch (Throwable ignored) {}
            return "error";
        }
    }

    public String startExport(String blobId, String filename, String mime) {
        if (!hasSessionKey()) return "locked";
        File f = blobFile(blobId);
        if (f == null) return "error";
        if (!f.exists()) return "not_found";
        try {
            String safeName = (filename == null || filename.trim().isEmpty()) ? "lockon-file" : filename.trim();
            String safeMime = (mime == null || mime.trim().isEmpty()) ? "application/octet-stream" : mime.trim();
            pendingExportId = blobId;
            pendingExportName = safeName;
            pendingExportMime = safeMime;
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType(safeMime);
            intent.putExtra(Intent.EXTRA_TITLE, safeName);
            host.setSuppressAutoLock(true);
            host.startBlobIntent(intent, REQ_BLOB_EXPORT);
            return "started";
        } catch (Throwable t) {
            pendingExportId = null;
            pendingExportName = null;
            pendingExportMime = null;
            try { host.setSuppressAutoLock(false); } catch (Throwable ignored) {}
            return "error";
        }
    }

    public boolean isBlobRequest(int requestCode) {
        return requestCode == REQ_BLOB_IMPORT || requestCode == REQ_BLOB_EXPORT;
    }

    public void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_BLOB_IMPORT) {
            final String kind = pendingImportKind == null ? "video" : pendingImportKind;
            final String blobId = pendingImportId;
            final long maxBytes = pendingImportMax;
            pendingImportKind = null;
            pendingImportId = null;
            pendingImportMax = 0L;
            if (resultCode != Activity.RESULT_OK || data == null || data.getData() == null || blobId == null) {
                notifyImportResult("cancelled", kind, blobId, null, null, 0L, 0L, 0L);
                return;
            }
            final Uri uri = data.getData();
            final Context appCtx = host.activity().getApplicationContext();
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    doImport(appCtx, uri, kind, blobId, maxBytes);
                }
            }, "lockon-blob-import");
            t.start();
            return;
        }
        if (requestCode == REQ_BLOB_EXPORT) {
            final String blobId = pendingExportId;
            final String name = pendingExportName;
            final String mime = pendingExportMime;
            pendingExportId = null;
            pendingExportName = null;
            pendingExportMime = null;
            if (resultCode != Activity.RESULT_OK || data == null || data.getData() == null || blobId == null) {
                notifyExportResult("cancelled");
                return;
            }
            final Uri uri = data.getData();
            final Context appCtx = host.activity().getApplicationContext();
            Thread t = new Thread(new Runnable() {
                @Override
                public void run() {
                    doExport(appCtx, uri, blobId, name, mime);
                }
            }, "lockon-blob-export");
            t.start();
        }
    }

    private void notifyImportResult(String status, String kind, String blobId, String name, String mime,
                                    long size, long limit, long attempted) {
        try {
            JSONObject o = new JSONObject();
            o.put("status", status);
            o.put("kind", kind == null ? "video" : kind);
            if (blobId != null) o.put("blobId", blobId);
            if (name != null) o.put("name", name);
            if (mime != null) o.put("mime", mime);
            o.put("size", size);
            if (limit > 0) o.put("limit", limit);
            if (attempted > 0) o.put("attempted", attempted);
            host.notifyJs("__aegisBlobImportResult", o.toString());
        } catch (Throwable ignored) {}
    }

    private void notifyExportResult(String status) {
        try {
            JSONObject o = new JSONObject();
            o.put("status", status);
            host.notifyJs("__aegisBlobExportResult", o.toString());
        } catch (Throwable ignored) {}
    }

    private void notifyProgress(String op, String blobId, long read, long total) {
        try {
            JSONObject o = new JSONObject();
            o.put("op", op);
            if (blobId != null) o.put("blobId", blobId);
            o.put("read", read);
            o.put("total", total);
            host.notifyJs("__aegisBlobProgress", o.toString());
        } catch (Throwable ignored) {}
    }

    private void doImport(Context ctx, Uri uri, final String kind, final String blobId, long maxBytes) {
        byte[] key = copyKey();
        if (key == null) {
            notifyImportResult("locked", kind, blobId, null, null, 0L, 0L, 0L);
            return;
        }
        String name = "video".equals(kind) ? "video" : "file";
        String mime = "application/octet-stream";
        long totalHint = -1L;
        File tmp = new File(dir, blobId + ".lck.tmp");
        File dst = new File(dir, blobId + ".lck");
        InputStream in = null;
        RandomAccessFile raf = null;
        try {
            ContentResolver cr = ctx.getContentResolver();
            String t = null;
            try { t = cr.getType(uri); } catch (Throwable ignored) {}
            if (t != null && !t.trim().isEmpty()) mime = t.trim();
            Cursor c = null;
            try {
                c = cr.query(uri, new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}, null, null, null);
                if (c != null && c.moveToFirst()) {
                    int ni = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    int si = c.getColumnIndex(OpenableColumns.SIZE);
                    if (ni >= 0 && !c.isNull(ni)) {
                        String dn = c.getString(ni);
                        if (dn != null && !dn.trim().isEmpty()) name = dn.trim();
                    }
                    if (si >= 0 && !c.isNull(si)) totalHint = c.getLong(si);
                }
            } catch (Throwable ignored) {
            } finally {
                if (c != null) { try { c.close(); } catch (Throwable ignored) {} }
            }
            in = cr.openInputStream(uri);
            if (in == null) throw new IOException("no input stream");
            if (!dir.exists()) dir.mkdirs();
            raf = new RandomAccessFile(tmp, "rw");
            final long totalKnown = totalHint;
            final String finalName = name;
            VaultBlobCipher.ProgressListener listener = new VaultBlobCipher.ProgressListener() {
                private long lastAt = 0L;
                @Override
                public void onProgress(long processed, long total) {
                    long now = System.currentTimeMillis();
                    boolean done = total > 0 && processed >= total;
                    if (!done && now - lastAt < 120L) return;
                    lastAt = now;
                    notifyProgress("import", blobId, processed, totalKnown > 0 ? totalKnown : total);
                }
            };
            long size = VaultBlobCipher.encrypt(raf, in, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, maxBytes, listener);
            raf.close();
            raf = null;
            try { in.close(); } catch (Throwable ignored) {}
            in = null;
            if (dst.exists()) dst.delete();
            if (!tmp.renameTo(dst)) throw new IOException("rename failed");
            notifyImportResult("ok", kind, blobId, finalName, mime, size, 0L, 0L);
        } catch (VaultBlobCipher.QuotaExceededException qe) {
            cleanupPartial(raf, in, tmp);
            notifyImportResult("quota_exceeded", kind, blobId, name, mime, 0L, qe.limitBytes, qe.attemptedBytes);
        } catch (Throwable e) {
            cleanupPartial(raf, in, tmp);
            notifyImportResult("error", kind, blobId, name, mime, 0L, 0L, 0L);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private void cleanupPartial(RandomAccessFile raf, InputStream in, File tmp) {
        if (raf != null) { try { raf.close(); } catch (Throwable ignored) {} }
        if (in != null) { try { in.close(); } catch (Throwable ignored) {} }
        try { if (tmp.exists()) tmp.delete(); } catch (Throwable ignored) {}
    }

    private void doExport(Context ctx, Uri uri, final String blobId, String name, String mime) {
        byte[] key = copyKey();
        if (key == null) {
            notifyExportResult("locked");
            return;
        }
        RandomAccessFile raf = null;
        OutputStream os = null;
        try {
            File f = blobFile(blobId);
            if (f == null || !f.exists()) {
                Arrays.fill(key, (byte) 0);
                notifyExportResult("not_found");
                return;
            }
            raf = new RandomAccessFile(f, "r");
            VaultBlobCipher.Header header = VaultBlobCipher.readHeader(raf);
            os = ctx.getContentResolver().openOutputStream(uri);
            if (os == null) throw new IOException("no output stream");
            VaultBlobCipher.ProgressListener listener = new VaultBlobCipher.ProgressListener() {
                private long lastAt = 0L;
                @Override
                public void onProgress(long processed, long total) {
                    long now = System.currentTimeMillis();
                    boolean done = total > 0 && processed >= total;
                    if (!done && now - lastAt < 120L) return;
                    lastAt = now;
                    notifyProgress("export", blobId, processed, total);
                }
            };
            VaultBlobCipher.decryptToStream(raf, header, key, os, listener);
            try { os.close(); } catch (Throwable ignored) {}
            os = null;
            raf.close();
            raf = null;
            notifyExportResult("ok");
        } catch (Throwable e) {
            notifyExportResult("error");
        } finally {
            if (os != null) { try { os.close(); } catch (Throwable ignored) {} }
            if (raf != null) { try { raf.close(); } catch (Throwable ignored) {} }
            Arrays.fill(key, (byte) 0);
        }
    }

    /* ---------- 로컬 가상 호스트 https://lockon.local/blob/{id} -> 206 Range 복호화 ---------- */

    public WebResourceResponse interceptRequest(WebResourceRequest request) {
        if (request == null || request.getUrl() == null) return null;
        Uri uri = request.getUrl();
        String hostName = uri.getHost();
        if (hostName == null || !VIRTUAL_HOST.equalsIgnoreCase(hostName)) return null;
        String path = uri.getPath();
        if (path == null || !path.startsWith("/blob/")) return null;
        String blobId = path.substring("/blob/".length());
        int slash = blobId.indexOf('/');
        if (slash >= 0) blobId = blobId.substring(0, slash);
        if (!BLOB_ID.matcher(blobId).matches()) {
            return simpleResponse(400, "Bad Request", "text/plain", "bad blob id");
        }
        byte[] key = copyKey();
        if (key == null) {
            return simpleResponse(403, "Forbidden", "text/plain", "locked");
        }
        RandomAccessFile raf = null;
        try {
            File f = blobFile(blobId);
            if (f == null || !f.exists()) {
                Arrays.fill(key, (byte) 0);
                return simpleResponse(404, "Not Found", "text/plain", "not found");
            }
            String mime = uri.getQueryParameter("mime");
            if (mime == null || mime.trim().isEmpty()) mime = "application/octet-stream";
            mime = SAFE_MIME.matcher(mime.trim()).replaceAll("");
            if (mime.isEmpty()) mime = "application/octet-stream";

            raf = new RandomAccessFile(f, "r");
            VaultBlobCipher.Header header;
            try {
                header = VaultBlobCipher.readHeader(raf);
            } catch (IOException he) {
                raf.close();
                Arrays.fill(key, (byte) 0);
                return simpleResponse(500, "Internal Server Error", "text/plain", "corrupt blob");
            }
            long total = header.plainSize;
            String rangeHeader = null;
            Map<String, String> reqHeaders = request.getRequestHeaders();
            if (reqHeaders != null) {
                for (Map.Entry<String, String> e : reqHeaders.entrySet()) {
                    if (e.getKey() != null && e.getKey().equalsIgnoreCase("Range")) {
                        rangeHeader = e.getValue();
                        break;
                    }
                }
            }
            long start = 0L;
            long end = total - 1L;
            boolean partial = false;
            if (rangeHeader != null) {
                long[] parsed = parseRange(rangeHeader, total);
                if (parsed == null) {
                    raf.close();
                    Arrays.fill(key, (byte) 0);
                    Map<String, String> h416 = new HashMap<String, String>();
                    h416.put("Content-Range", "bytes */" + total);
                    h416.put("Accept-Ranges", "bytes");
                    return new WebResourceResponse("text/plain", null, 416, "Range Not Satisfiable",
                            h416, new ByteArrayInputStream(new byte[0]));
                }
                start = parsed[0];
                end = parsed[1];
                partial = true;
            }
            long length = (total <= 0) ? 0L : Math.max(0L, end - start + 1L);
            Map<String, String> headers = new HashMap<String, String>();
            headers.put("Accept-Ranges", "bytes");
            headers.put("Content-Type", mime);
            headers.put("Content-Length", String.valueOf(length));
            headers.put("Cache-Control", "no-store");
            int status;
            String reason;
            if (partial) {
                status = 206;
                reason = "Partial Content";
                headers.put("Content-Range", "bytes " + start + "-" + end + "/" + total);
            } else {
                status = 200;
                reason = "OK";
            }
            InputStream body = new BlobStream(raf, header, key, start, end);
            raf = null; // 스트림이 소유
            key = null;
            return new WebResourceResponse(mime, null, status, reason, headers, body);
        } catch (Throwable t) {
            if (raf != null) { try { raf.close(); } catch (Throwable ignored) {} }
            if (key != null) Arrays.fill(key, (byte) 0);
            return simpleResponse(500, "Internal Server Error", "text/plain", "error");
        }
    }

    private static WebResourceResponse simpleResponse(int status, String reason, String mime, String body) {
        Map<String, String> headers = new HashMap<String, String>();
        headers.put("Cache-Control", "no-store");
        return new WebResourceResponse(mime, null, status, reason, headers,
                new ByteArrayInputStream(body.getBytes()));
    }

    /** "bytes=start-end" | "bytes=start-" | "bytes=-suffix" 파싱. 불가하면 null. */
    static long[] parseRange(String headerValue, long total) {
        if (headerValue == null || total <= 0) return null;
        String v = headerValue.trim();
        if (!v.toLowerCase().startsWith("bytes=")) return null;
        v = v.substring(6).trim();
        int comma = v.indexOf(',');
        if (comma >= 0) v = v.substring(0, comma).trim();
        int dash = v.indexOf('-');
        if (dash < 0) return null;
        String s = v.substring(0, dash).trim();
        String e = v.substring(dash + 1).trim();
        try {
            long start;
            long end;
            if (s.isEmpty()) {
                if (e.isEmpty()) return null;
                long suffix = Long.parseLong(e);
                if (suffix <= 0) return null;
                start = Math.max(0L, total - suffix);
                end = total - 1L;
            } else {
                start = Long.parseLong(s);
                if (e.isEmpty()) end = total - 1L;
                else end = Long.parseLong(e);
            }
            if (start < 0 || start >= total) return null;
            if (end >= total) end = total - 1L;
            if (end < start) return null;
            return new long[]{start, end};
        } catch (NumberFormatException nfe) {
            return null;
        }
    }

    /**
     * 206 Range 응답 본문 — 요청 범위에 해당하는 청크만 필요할 때 메모리에서 복호화해 흘려보낸다.
     * 소유한 RandomAccessFile·key·복호화 버퍼는 close() 시 0으로 지운다.
     */
    static final class BlobStream extends InputStream {
        private final RandomAccessFile raf;
        private final VaultBlobCipher.Header header;
        private final byte[] key;
        private final long endInclusive;
        private long pos;
        private byte[] chunk = null;
        private long chunkIndex = -1L;
        private boolean closed = false;

        BlobStream(RandomAccessFile raf, VaultBlobCipher.Header header, byte[] key, long start, long endInclusive) {
            this.raf = raf;
            this.header = header;
            this.key = key;
            this.pos = start;
            this.endInclusive = endInclusive;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int r = read(one, 0, 1);
            return r < 0 ? -1 : (one[0] & 0xFF);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (closed) throw new IOException("closed");
            if (len == 0) return 0;
            if (pos > endInclusive) return -1;
            int want = (int) Math.min((long) len, endInclusive - pos + 1L);
            long ci = pos / header.chunkSize;
            if (chunk == null || ci != chunkIndex) {
                if (chunk != null) Arrays.fill(chunk, (byte) 0);
                chunk = VaultBlobCipher.decryptChunk(raf, header, key, ci);
                chunkIndex = ci;
            }
            int within = (int) (pos - ci * (long) header.chunkSize);
            int avail = chunk.length - within;
            int n = Math.min(want, avail);
            System.arraycopy(chunk, within, b, off, n);
            pos += n;
            return n;
        }

        @Override
        public int available() {
            long rem = endInclusive - pos + 1L;
            if (rem <= 0) return 0;
            return (int) Math.min(Integer.MAX_VALUE, rem);
        }

        @Override
        public void close() {
            if (closed) return;
            closed = true;
            if (chunk != null) {
                Arrays.fill(chunk, (byte) 0);
                chunk = null;
            }
            try { raf.close(); } catch (Throwable ignored) {}
            Arrays.fill(key, (byte) 0);
        }
    }
}
