package com.aegisvault.app;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * LockOn (락온) v1.0.5 — 대용량 암호화 저장소(.lck)용 순수 Java 청크 암호화 코어.
 *
 * Android 의존성이 전혀 없는 순수 Java 클래스라 JVM(javac + java)에서 그대로 단위 검증한다.
 *
 * 파일 포맷 (.lck):
 *   [0..3]    magic      = "LKB1"
 *   [4..7]    version    = 1 (big-endian int)
 *   [8..11]   chunkSize  = 청크 평문 크기(byte, 기본 1,048,576 = 1MB)
 *   [12..19]  plainSize  = 전체 평문 크기(byte, big-endian long)
 *   [20..31]  baseNonce  = 12바이트 랜덤 기본 nonce
 *   이후 chunk 0..N-1 이 차례로 저장:
 *     ciphertext_i = AES-256-GCM(key, nonce_i, AAD_i, plaintext_i)  (16바이트 인증 태그 포함)
 *     - nonce_i = baseNonce 의 마지막 8바이트에 청크 인덱스 i 를 little-endian 으로 XOR
 *     - AAD_i   = magic(4) || version(4) || chunkSize(4) || baseNonce(12) || index(8, BE)
 *   각 청크는 독립된 GCM 인증 태그를 갖고, 파일 오프셋이 상수라 임의 청크(Random-access / HTTP Range)만
 *   골라서 복호화할 수 있다. 평문 키·평문 영상은 디스크에 0바이트도 기록하지 않는다.
 */
public final class VaultBlobCipher {

    public static final byte[] MAGIC = { 'L', 'K', 'B', '1' };
    public static final int VERSION = 1;
    public static final int DEFAULT_CHUNK_SIZE = 1024 * 1024; // 1MB
    public static final int HEADER_SIZE = 32;                 // 4 + 4 + 4 + 8 + 12
    public static final int NONCE_SIZE = 12;
    public static final int KEY_SIZE = 32;                    // AES-256
    public static final int TAG_BITS = 128;
    public static final int TAG_BYTES = 16;

    /** 진행률 콜백(읽은 평문 바이트, 전체 크기(모르면 -1)). */
    public interface ProgressListener {
        void onProgress(long processed, long total);
    }

    /** 저장 용량 한도 초과 시 던진다(호출자가 부분 파일을 삭제). */
    public static final class QuotaExceededException extends IOException {
        public final long limitBytes;
        public final long attemptedBytes;

        public QuotaExceededException(long limitBytes, long attemptedBytes) {
            super("quota exceeded: attempted " + attemptedBytes + " > limit " + limitBytes);
            this.limitBytes = limitBytes;
            this.attemptedBytes = attemptedBytes;
        }
    }

    /** 헤더/청크 인증 실패(변조·잘못된 키·손상). */
    public static final class CorruptBlobException extends IOException {
        public CorruptBlobException(String message) {
            super(message);
        }

        public CorruptBlobException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** 파싱된 .lck 헤더. */
    public static final class Header {
        public final int version;
        public final int chunkSize;
        public final long plainSize;
        public final byte[] baseNonce;
        public final byte[] raw;

        Header(int version, int chunkSize, long plainSize, byte[] baseNonce, byte[] raw) {
            this.version = version;
            this.chunkSize = chunkSize;
            this.plainSize = plainSize;
            this.baseNonce = baseNonce;
            this.raw = raw;
        }

        public long chunkCount() {
            if (plainSize <= 0) return 0;
            return (plainSize + (long) chunkSize - 1) / (long) chunkSize;
        }

        /** i번째 청크의 평문 길이. */
        public int chunkPlainLength(long index) {
            long start = index * (long) chunkSize;
            if (start >= plainSize) return 0;
            return (int) Math.min((long) chunkSize, plainSize - start);
        }

        /** i번째 청크의 파일 시작 오프셋. */
        public long chunkFileOffset(long index) {
            return HEADER_SIZE + index * ((long) chunkSize + TAG_BYTES);
        }

        /** .lck 파일 전체 크기(예상). */
        public long fileSize() {
            long chunks = chunkCount();
            return HEADER_SIZE + plainSize + chunks * TAG_BYTES;
        }
    }

    private VaultBlobCipher() {}

    public static void validateKey(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("key must be 32 bytes (AES-256)");
        }
    }

    public static byte[] randomBaseNonce() {
        byte[] nonce = new byte[NONCE_SIZE];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    public static byte[] serializeHeader(int chunkSize, long plainSize, byte[] baseNonce) {
        if (chunkSize <= 0) throw new IllegalArgumentException("chunkSize must be > 0");
        if (plainSize < 0) throw new IllegalArgumentException("plainSize must be >= 0");
        if (baseNonce == null || baseNonce.length != NONCE_SIZE) {
            throw new IllegalArgumentException("baseNonce must be 12 bytes");
        }
        byte[] h = new byte[HEADER_SIZE];
        System.arraycopy(MAGIC, 0, h, 0, 4);
        putInt(h, 4, VERSION);
        putInt(h, 8, chunkSize);
        putLong(h, 12, plainSize);
        System.arraycopy(baseNonce, 0, h, 20, NONCE_SIZE);
        return h;
    }

    public static Header parseHeader(byte[] raw) throws IOException {
        if (raw == null || raw.length < HEADER_SIZE) {
            throw new CorruptBlobException("header too short");
        }
        for (int i = 0; i < 4; i++) {
            if (raw[i] != MAGIC[i]) throw new CorruptBlobException("bad magic");
        }
        int version = getInt(raw, 4);
        if (version != VERSION) throw new CorruptBlobException("unsupported version: " + version);
        int chunkSize = getInt(raw, 8);
        if (chunkSize <= 0) throw new CorruptBlobException("bad chunkSize: " + chunkSize);
        long plainSize = getLong(raw, 12);
        if (plainSize < 0) throw new CorruptBlobException("bad plainSize: " + plainSize);
        byte[] baseNonce = new byte[NONCE_SIZE];
        System.arraycopy(raw, 20, baseNonce, 0, NONCE_SIZE);
        byte[] rawCopy = Arrays.copyOf(raw, HEADER_SIZE);
        return new Header(version, chunkSize, plainSize, baseNonce, rawCopy);
    }

    public static Header readHeader(RandomAccessFile raf) throws IOException {
        byte[] buf = new byte[HEADER_SIZE];
        raf.seek(0);
        raf.readFully(buf);
        return parseHeader(buf);
    }

    /** 청크 i의 nonce = baseNonce(12)의 마지막 8바이트에 i를 little-endian XOR. */
    public static byte[] chunkNonce(byte[] baseNonce, long index) {
        byte[] n = baseNonce.clone();
        long v = index;
        for (int i = 0; i < 8; i++) {
            n[NONCE_SIZE - 1 - i] ^= (byte) (v & 0xFFL);
            v >>>= 8;
        }
        return n;
    }

    /** 청크 i의 GCM AAD = magic || version || chunkSize || baseNonce || index(BE 8). */
    public static byte[] chunkAad(int chunkSize, byte[] baseNonce, long index) {
        byte[] aad = new byte[4 + 4 + 4 + NONCE_SIZE + 8];
        System.arraycopy(MAGIC, 0, aad, 0, 4);
        putInt(aad, 4, VERSION);
        putInt(aad, 8, chunkSize);
        System.arraycopy(baseNonce, 0, aad, 12, NONCE_SIZE);
        putLong(aad, 24, index);
        return aad;
    }

    /**
     * InputStream을 청크 단위로 읽어 RandomAccessFile에 .lck로 스트리밍 암호화한다.
     *
     * @param out       덮어쓸 대상 파일 (0에서 시작, 헤더 플레이스홀더 → 데이터 → 헤더 plainSize 갱신)
     * @param in        평문 입력 스트림 (한 번도 전체를 메모리에 올리지 않는다)
     * @param key       32바이트 AES-256 키 (복사하지 않고 읽기만 한다)
     * @param chunkSize 청크 평문 크기 (기본 1MB)
     * @param maxBytes  0이면 무제한, >0이면 이 바이트를 넘는 순간 QuotaExceededException
     * @param listener  진행률 콜백(없으면 null)
     * @return 기록된 평문 총 바이트 수
     */
    public static long encrypt(RandomAccessFile out, InputStream in, byte[] key, int chunkSize,
                               long maxBytes, ProgressListener listener) throws IOException {
        validateKey(key);
        if (chunkSize <= 0) throw new IllegalArgumentException("chunkSize must be > 0");
        byte[] baseNonce = randomBaseNonce();
        out.setLength(0);
        out.seek(0);
        out.write(serializeHeader(chunkSize, 0L, baseNonce)); // plainSize는 마지막에 다시 쓴다

        Cipher cipher;
        try {
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new IOException("AES/GCM unavailable", e);
        }
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        byte[] buf = new byte[chunkSize];
        long processed = 0L;
        long total = -1L;
        // 알려진 Content-Length(스트림 크기)를 진행률 분모로 쓰기 위해 시도(실패해도 무방)
        try { total = in.available(); } catch (Throwable ignored) {}
        int lastReported = -1;

        try {
            long index = 0L;
            while (true) {
                int n = readChunk(in, buf, chunkSize);
                if (n <= 0) break;
                if (maxBytes > 0 && processed + n > maxBytes) {
                    throw new QuotaExceededException(maxBytes, processed + n);
                }
                try {
                    cipher.init(Cipher.ENCRYPT_MODE, keySpec,
                            new GCMParameterSpec(TAG_BITS, chunkNonce(baseNonce, index)));
                    cipher.updateAAD(chunkAad(chunkSize, baseNonce, index));
                } catch (GeneralSecurityException e) {
                    throw new IOException("cipher init failed", e);
                }
                byte[] ct;
                try {
                    ct = cipher.doFinal(buf, 0, n);
                } catch (GeneralSecurityException e) {
                    throw new IOException("encrypt failed", e);
                }
                out.write(ct);
                processed += n;
                index++;
                if (listener != null) {
                    int pct = total > 0 ? (int) Math.min(100L, processed * 100L / total) : (int) (processed / (1024 * 1024));
                    if (pct != lastReported) {
                        lastReported = pct;
                        listener.onProgress(processed, total > 0 ? total : -1L);
                    }
                }
            }
        } catch (QuotaExceededException qe) {
            throw qe;
        } catch (IOException ioe) {
            throw ioe;
        } finally {
            Arrays.fill(buf, (byte) 0);
        }

        // 헤더의 plainSize 갱신
        out.seek(0);
        out.write(serializeHeader(chunkSize, processed, baseNonce));
        out.seek(out.length());
        if (listener != null) listener.onProgress(processed, processed);
        return processed;
    }

    /** i번째 청크만 복호화해 평문 바이트를 돌려준다(Random-access / HTTP Range의 핵심). */
    public static byte[] decryptChunk(RandomAccessFile raf, Header header, byte[] key, long index) throws IOException {
        validateKey(key);
        long chunks = header.chunkCount();
        if (index < 0 || index >= chunks) {
            throw new CorruptBlobException("chunk index out of range: " + index);
        }
        int plainLen = header.chunkPlainLength(index);
        int ctLen = plainLen + TAG_BYTES;
        byte[] ct = new byte[ctLen];
        raf.seek(header.chunkFileOffset(index));
        raf.readFully(ct);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_BITS, chunkNonce(header.baseNonce, index)));
            cipher.updateAAD(chunkAad(header.chunkSize, header.baseNonce, index));
            return cipher.doFinal(ct);
        } catch (GeneralSecurityException e) {
            throw new CorruptBlobException("chunk authentication failed: " + index, e);
        }
    }

    /** 전체 청크를 차례로 복호화해 OutputStream에 기록한다(SAF 내보내기 스트리밍). */
    public static long decryptToStream(RandomAccessFile raf, Header header, byte[] key,
                                       OutputStream out, ProgressListener listener) throws IOException {
        validateKey(key);
        long chunks = header.chunkCount();
        long written = 0L;
        int lastPct = -1;
        for (long i = 0; i < chunks; i++) {
            byte[] pt = decryptChunk(raf, header, key, i);
            out.write(pt);
            Arrays.fill(pt, (byte) 0);
            written += header.chunkPlainLength(i);
            if (listener != null && header.plainSize > 0) {
                int pct = (int) Math.min(100L, written * 100L / header.plainSize);
                if (pct != lastPct) {
                    lastPct = pct;
                    listener.onProgress(written, header.plainSize);
                }
            }
        }
        out.flush();
        return written;
    }

    /**
     * 평문 [start, endInclusive] 구간만 골라 복호화한다(임의 위치 Range 복호화).
     * HTTP Range 요청에서 해당 청크들만 메모리에 올린다.
     */
    public static byte[] decryptRange(RandomAccessFile raf, Header header, byte[] key,
                                      long start, long endInclusive) throws IOException {
        validateKey(key);
        if (start < 0 || endInclusive < start || endInclusive >= header.plainSize) {
            throw new IllegalArgumentException("invalid range: " + start + "-" + endInclusive + " / " + header.plainSize);
        }
        int len = (int) (endInclusive - start + 1);
        byte[] out = new byte[len];
        int outPos = 0;
        long pos = start;
        long firstChunk = start / header.chunkSize;
        long lastChunk = endInclusive / header.chunkSize;
        for (long ci = firstChunk; ci <= lastChunk; ci++) {
            byte[] pt = decryptChunk(raf, header, key, ci);
            long chunkStart = ci * (long) header.chunkSize;
            int from = (int) (Math.max(start, chunkStart) - chunkStart);
            int to = (int) (Math.min(endInclusive, chunkStart + pt.length - 1) - chunkStart);
            int copyLen = to - from + 1;
            System.arraycopy(pt, from, out, outPos, copyLen);
            outPos += copyLen;
            Arrays.fill(pt, (byte) 0);
            pos += copyLen;
        }
        if (outPos != len) throw new CorruptBlobException("range decrypt short read");
        return out;
    }

    /** 청크 전체 평문을 합친 바이트(테스트/소형 확인용). */
    public static byte[] decryptAll(RandomAccessFile raf, Header header, byte[] key) throws IOException {
        validateKey(key);
        if (header.plainSize > Integer.MAX_VALUE - 8) throw new IOException("too large for in-memory decryptAll");
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream((int) header.plainSize);
        decryptToStream(raf, header, key, bos, null);
        return bos.toByteArray();
    }

    public static void zero(byte[] bytes) {
        if (bytes != null) Arrays.fill(bytes, (byte) 0);
    }

    /* ---------- 내부 유틸 ---------- */

    private static int readChunk(InputStream in, byte[] buf, int chunkSize) throws IOException {
        int off = 0;
        while (off < chunkSize) {
            int r = in.read(buf, off, chunkSize - off);
            if (r < 0) break;
            if (r == 0) continue;
            off += r;
        }
        return off;
    }

    private static void putInt(byte[] b, int off, int v) {
        b[off] = (byte) (v >>> 24);
        b[off + 1] = (byte) (v >>> 16);
        b[off + 2] = (byte) (v >>> 8);
        b[off + 3] = (byte) v;
    }

    private static int getInt(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static void putLong(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) (v >>> (56 - i * 8));
        }
    }

    private static long getLong(byte[] b, int off) {
        long v = 0;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (b[off + i] & 0xFFL);
        }
        return v;
    }
}
