import com.aegisvault.app.VaultBlobCipher;
import com.aegisvault.app.VaultBlobCipher.CorruptBlobException;
import com.aegisvault.app.VaultBlobCipher.Header;
import com.aegisvault.app.VaultBlobCipher.QuotaExceededException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.RandomAccessFile;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * LockOn v1.0.5 — VaultBlobCipher JVM 실측 테스트 (Android 의존성 0, 실제 AES-256-GCM).
 * 실행: javac -d /tmp/lktest VaultBlobCipher.java VaultBlobCipherTest.java && java -cp /tmp/lktest VaultBlobCipherTest
 */
public class VaultBlobCipherTest {

    static int pass = 0;
    static int fail = 0;

    static void check(boolean cond, String msg) {
        if (cond) {
            pass++;
            System.out.println("PASS | " + msg);
        } else {
            fail++;
            System.out.println("FAIL | " + msg);
        }
    }

    static byte[] patternBytes(int len, int seed) {
        byte[] b = new byte[len];
        // 압축되지 않는 결정적 패턴(평문 흔적 검색에도 사용)
        long x = 0x9E3779B97F4A7C15L ^ seed;
        for (int i = 0; i < len; i++) {
            x ^= x << 13;
            x ^= x >>> 7;
            x ^= x << 17;
            b[i] = (byte) (x & 0xFF);
        }
        return b;
    }

    static byte[] randomKey() {
        byte[] k = new byte[32];
        new SecureRandom().nextBytes(k);
        return k;
    }

    static long encryptToFile(File f, byte[] plain, byte[] key, int chunkSize, long maxBytes, final long[] progressCalls) throws Exception {
        try (RandomAccessFile raf = new RandomAccessFile(f, "rw")) {
            VaultBlobCipher.ProgressListener l = progressCalls == null ? null : new VaultBlobCipher.ProgressListener() {
                public void onProgress(long processed, long total) { progressCalls[0]++; progressCalls[1] = processed; }
            };
            return VaultBlobCipher.encrypt(raf, new ByteArrayInputStream(plain), key, chunkSize, maxBytes, l);
        }
    }

    static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    public static void main(String[] args) throws Exception {
        File dir = new File(System.getProperty("java.io.tmpdir"), "lockon-cipher-test-" + System.nanoTime());
        dir.mkdirs();
        byte[] key = randomKey();
        byte[] wrongKey = randomKey();

        /* 1) 대용량 멀티 청크 왕복: 5MB + 123 bytes (6 청크) — 기본 1MB 청크 */
        int bigLen = 5 * 1024 * 1024 + 123;
        byte[] big = patternBytes(bigLen, 11);
        File f1 = new File(dir, "big.lck");
        long[] prog = new long[2];
        long written = encryptToFile(f1, big, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, 0, prog);
        check(written == bigLen, "encrypt returns plainSize 5MB+123 (" + written + ")");
        check(prog[0] > 0 && prog[1] == bigLen, "progress callback invoked (" + prog[0] + " calls, last=" + prog[1] + ")");
        try (RandomAccessFile raf = new RandomAccessFile(f1, "r")) {
            Header h = VaultBlobCipher.readHeader(raf);
            check(h.version == VaultBlobCipher.VERSION, "header version = 1");
            check(h.chunkSize == 1024 * 1024, "header chunkSize = 1048576");
            check(h.plainSize == bigLen, "header plainSize == " + bigLen);
            check(h.chunkCount() == 6, "chunkCount == 6 (got " + h.chunkCount() + ")");
            check(h.fileSize() == raf.length(), "file size == header+plain+6*16 (" + raf.length() + ")");
            check(h.chunkPlainLength(5) == 123, "last chunk plain length 123");
            // 헤더 magic
            byte[] raw = new byte[4];
            raf.seek(0);
            raf.readFully(raw);
            check(new String(raw, "US-ASCII").equals("LKB1"), "file magic 'LKB1'");
            // 전체 복호화 일치
            byte[] back = VaultBlobCipher.decryptAll(raf, h, key);
            check(Arrays.equals(back, big), "full decrypt roundtrip equals original 5MB+123");
            // 잘못된 키 실패
            boolean wrongKeyFailed = false;
            try { VaultBlobCipher.decryptChunk(raf, h, wrongKey, 0); } catch (CorruptBlobException e) { wrongKeyFailed = true; }
            check(wrongKeyFailed, "wrong key rejected (GCM auth failure)");
            // 청크별 nonce 고유성
            byte[] n0 = VaultBlobCipher.chunkNonce(h.baseNonce, 0);
            byte[] n1 = VaultBlobCipher.chunkNonce(h.baseNonce, 1);
            byte[] n2 = VaultBlobCipher.chunkNonce(h.baseNonce, 2);
            check(!Arrays.equals(n0, n1) && !Arrays.equals(n1, n2) && !Arrays.equals(n0, n2), "per-chunk nonces are unique");
            check(Arrays.equals(n0, h.baseNonce), "chunk 0 nonce == baseNonce");
            // 임의 위치 Range(임의 오프셋) 복호화 슬라이스
            int[][] ranges = {
                    {0, 0}, {0, 15}, {17, 4096}, {1048575, 1048576}, {1048576, 1048576},
                    {1048576, 2097151}, {2500001, 4600000}, {5242000, bigLen - 1},
                    {bigLen - 1, bigLen - 1}, {bigLen - 500, bigLen - 1}, {1234567, 1234567}
            };
            boolean allRangesOk = true;
            for (int[] r : ranges) {
                byte[] slice = VaultBlobCipher.decryptRange(raf, h, key, r[0], r[1]);
                byte[] expect = Arrays.copyOfRange(big, r[0], r[1] + 1);
                if (!Arrays.equals(slice, expect)) {
                    allRangesOk = false;
                    System.out.println("  range mismatch " + r[0] + "-" + r[1]);
                }
            }
            check(allRangesOk, "random-access Range decrypt slices match (" + ranges.length + " ranges incl. cross-chunk boundaries)");
            // decryptToStream
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            long streamed = VaultBlobCipher.decryptToStream(raf, h, key, bos, null);
            check(streamed == bigLen && Arrays.equals(bos.toByteArray(), big), "decryptToStream roundtrip equals original");
            // 파일 안에 평문 0바이트(16바이트 평문 마커가 파일에 나타나지 않음)
            byte[] marker = Arrays.copyOfRange(big, 1048576 + 200, 1048576 + 200 + 16);
            try (RandomAccessFile rf = new RandomAccessFile(f1, "r")) {
                byte[] all = new byte[(int) rf.length()];
                rf.readFully(all);
                check(indexOf(all, marker) < 0, "plaintext marker bytes are absent from .lck file");
                check(indexOf(all, Arrays.copyOfRange(big, 0, 16)) < 0, "first plaintext bytes absent from .lck file");
            }
        }

        /* 2) 변조된 청크 태그 / 변조된 암호문 실패 + 다른 청크는 독립적으로 정상 */
        File f2 = new File(dir, "tamper.lck");
        encryptToFile(f2, big, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, 0, null);
        try (RandomAccessFile raf = new RandomAccessFile(f2, "rw")) {
            Header h = VaultBlobCipher.readHeader(raf);
            long tamperPos = h.chunkFileOffset(2) + 100;
            raf.seek(tamperPos);
            byte orig = raf.readByte();
            raf.seek(tamperPos);
            raf.writeByte(orig ^ 0x01);
            boolean chunk2Fail = false;
            try { VaultBlobCipher.decryptChunk(raf, h, key, 2); } catch (CorruptBlobException e) { chunk2Fail = true; }
            check(chunk2Fail, "tampered ciphertext/tag in chunk 2 fails auth");
            boolean chunk1Ok = Arrays.equals(VaultBlobCipher.decryptChunk(raf, h, key, 1), Arrays.copyOfRange(big, 1048576, 2097152));
            check(chunk1Ok, "chunk 1 still decrypts independently (chunk isolation)");
            boolean streamFail = false;
            try { VaultBlobCipher.decryptToStream(raf, h, key, new ByteArrayOutputStream(), null); } catch (CorruptBlobException e) { streamFail = true; }
            check(streamFail, "full stream decrypt aborts on tampered chunk 2");
            boolean rangeFail = false;
            try { VaultBlobCipher.decryptRange(raf, h, key, 2L * 1048576 + 50, 2L * 1048576 + 60); } catch (CorruptBlobException e) { rangeFail = true; }
            check(rangeFail, "range decrypt spanning tampered chunk fails");
            // 태그만 변조(마지막 16바이트 중 1바이트)
            raf.seek(tamperPos); raf.writeByte(orig);
            long tagPos = h.chunkFileOffset(2) + h.chunkPlainLength(2) + 5;
            raf.seek(tagPos);
            byte tagOrig = raf.readByte();
            raf.seek(tagPos);
            raf.writeByte(tagOrig ^ 0x80);
            boolean tagFail = false;
            try { VaultBlobCipher.decryptChunk(raf, h, key, 2); } catch (CorruptBlobException e) { tagFail = true; }
            check(tagFail, "tampered GCM tag in chunk 2 fails auth");
            raf.seek(tagPos); raf.writeByte(tagOrig);
            check(Arrays.equals(VaultBlobCipher.decryptChunk(raf, h, key, 2), Arrays.copyOfRange(big, 2 * 1048576, 3 * 1048576)), "restored chunk 2 decrypts again");
        }

        /* 3) 헤더 변조 */
        File f3 = new File(dir, "hdr.lck");
        encryptToFile(f3, big, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, 0, null);
        try (RandomAccessFile raf = new RandomAccessFile(f3, "rw")) {
            Header h = VaultBlobCipher.readHeader(raf);
            raf.seek(20); // baseNonce 첫 바이트 변조
            byte b0 = raf.readByte();
            raf.seek(20);
            raf.writeByte(b0 ^ 0x01);
            Header h2 = VaultBlobCipher.readHeader(raf);
            boolean nonceTamperFail = false;
            try { VaultBlobCipher.decryptChunk(raf, h2, key, 0); } catch (CorruptBlobException e) { nonceTamperFail = true; }
            check(nonceTamperFail, "tampered header baseNonce breaks chunk auth");
            raf.seek(20); raf.writeByte(b0);
            // magic 변조
            raf.seek(0); raf.writeByte('X');
            boolean magicFail = false;
            try { VaultBlobCipher.readHeader(raf); } catch (CorruptBlobException e) { magicFail = true; }
            check(magicFail, "bad magic rejected on parseHeader");
            raf.seek(0); raf.writeByte('L');
            // chunkSize 변조(헤더 AAD 불일치)
            raf.seek(8); raf.writeInt(2 * 1024 * 1024);
            Header h3 = VaultBlobCipher.readHeader(raf);
            boolean csFail = false;
            try { VaultBlobCipher.decryptChunk(raf, h3, key, 0); } catch (CorruptBlobException e) { csFail = true; }
            check(csFail, "tampered header chunkSize breaks chunk auth");
        }

        /* 4) 경계 크기: 0바이트, 1바이트, 정확히 청크 경계(2MB), 청크+1 */
        int[] sizes = {0, 1, 15, 16, 1024 * 1024 - 1, 1024 * 1024, 1024 * 1024 + 1, 2 * 1024 * 1024};
        boolean edgesOk = true;
        for (int sz : sizes) {
            byte[] p = patternBytes(sz, 7 + sz);
            File fe = new File(dir, "edge-" + sz + ".lck");
            long w = encryptToFile(fe, p, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, 0, null);
            try (RandomAccessFile raf = new RandomAccessFile(fe, "r")) {
                Header h = VaultBlobCipher.readHeader(raf);
                byte[] back = VaultBlobCipher.decryptAll(raf, h, key);
                boolean ok = w == sz && h.plainSize == sz && Arrays.equals(back, p);
                long expectedChunks = sz == 0 ? 0 : (sz + 1024L * 1024 - 1) / (1024L * 1024);
                if (h.chunkCount() != expectedChunks) ok = false;
                if (sz > 0) {
                    byte[] first = VaultBlobCipher.decryptRange(raf, h, key, 0, 0);
                    byte[] last = VaultBlobCipher.decryptRange(raf, h, key, sz - 1, sz - 1);
                    if (first[0] != p[0] || last[0] != p[sz - 1]) ok = false;
                }
                if (!ok) { edgesOk = false; System.out.println("  edge failed size=" + sz); }
            }
        }
        check(edgesOk, "edge sizes roundtrip (0, 1, 15, 16, 1MB-1, 1MB, 1MB+1, 2MB)");

        /* 5) 용량 한도 초과 시 QuotaExceededException + 부분 파일 정리 가능 */
        File f5 = new File(dir, "quota.lck");
        long limit = 2L * 1024 * 1024 + 500; // 2MB + 500B
        boolean quota = false;
        long attempted = 0;
        try {
            encryptToFile(f5, big, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, limit, null);
        } catch (QuotaExceededException qe) {
            quota = qe.limitBytes == limit;
            attempted = qe.attemptedBytes;
        }
        check(quota && attempted > limit, "quota exceeded stops streaming at limit (" + attempted + " > " + limit + ")");
        // 정확히 limit 크기는 통과
        File f5b = new File(dir, "quota-ok.lck");
        byte[] exact = patternBytes((int) limit, 3);
        long wExact = encryptToFile(f5b, exact, key, VaultBlobCipher.DEFAULT_CHUNK_SIZE, limit, null);
        check(wExact == limit, "exact limit size is allowed");

        /* 6) 커스텀 청크 크기(64KB)로 5MB 암호화 → 청크 수/랜덤 접근 */
        File f6 = new File(dir, "chunk64k.lck");
        long w6 = encryptToFile(f6, big, key, 64 * 1024, 0, null);
        try (RandomAccessFile raf = new RandomAccessFile(f6, "r")) {
            Header h = VaultBlobCipher.readHeader(raf);
            boolean ok = w6 == bigLen && h.chunkSize == 65536 && h.chunkCount() == (bigLen + 65535L) / 65536L;
            byte[] mid = VaultBlobCipher.decryptRange(raf, h, key, 3_000_000, 3_000_999);
            ok = ok && Arrays.equals(mid, Arrays.copyOfRange(big, 3_000_000, 3_001_000));
            check(ok, "custom 64KB chunk size: chunkCount=" + h.chunkCount() + ", random range ok");
            boolean badIdx = false;
            try { VaultBlobCipher.decryptChunk(raf, h, key, h.chunkCount()); } catch (CorruptBlobException e) { badIdx = true; }
            check(badIdx, "out-of-range chunk index rejected");
            boolean badRange = false;
            try { VaultBlobCipher.decryptRange(raf, h, key, 0, bigLen); } catch (IllegalArgumentException e) { badRange = true; }
            check(badRange, "out-of-bounds range rejected");
        }

        /* 7) 키 길이 검증 */
        boolean badKey = false;
        try { VaultBlobCipher.decryptChunk(new RandomAccessFile(f6, "r"), VaultBlobCipher.readHeader(new RandomAccessFile(f6, "r")), new byte[16], 0); }
        catch (IllegalArgumentException e) { badKey = true; }
        check(badKey, "16-byte key rejected (requires AES-256 32 bytes)");

        /* cleanup */
        File[] files = dir.listFiles();
        if (files != null) for (File f : files) f.delete();
        dir.delete();

        System.out.println("----------------------------------------");
        System.out.println("VaultBlobCipher JVM: " + pass + " passed, " + fail + " failed");
        if (fail > 0) System.exit(1);
    }
}
