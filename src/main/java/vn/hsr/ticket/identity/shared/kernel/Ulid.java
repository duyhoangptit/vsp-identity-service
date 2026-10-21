package vn.hsr.ticket.identity.shared.kernel;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.UUID;

/**
 * Sinh ULID lưu dưới dạng UUID (48 bit thời gian + 80 bit ngẫu nhiên), đúng quy ước baseline 02-DATABASE-DESIGN:
 * khoá chính nghiệp vụ là ULID lưu kiểu uuid, sắp xếp được theo thời gian.
 */
public final class Ulid {

    private static final char[] CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray();
    private static final SecureRandom RANDOM = new SecureRandom();

    private Ulid() {
    }

    public static UUID next(Clock clock) {
        long timestamp = clock.millis();
        byte[] random = new byte[10];
        RANDOM.nextBytes(random);
        long msb = (timestamp << 16) | ((random[0] & 0xFFL) << 8) | (random[1] & 0xFFL);
        long lsb = 0;
        for (int i = 2; i < 10; i++) {
            lsb = (lsb << 8) | (random[i] & 0xFFL);
        }
        return new UUID(msb, lsb);
    }

    /** Dạng chuỗi 26 ký tự Crockford base32, dùng cho log và token. */
    public static String toString(UUID id) {
        BigInteger value = new BigInteger(1, toBytes(id));
        char[] out = new char[26];
        for (int i = 25; i >= 0; i--) {
            out[i] = CROCKFORD[value.and(BigInteger.valueOf(31)).intValue()];
            value = value.shiftRight(5);
        }
        return new String(out);
    }

    public static UUID fromString(String text) {
        if (text == null || text.length() != 26) {
            throw new IllegalArgumentException("ULID phải có 26 ký tự");
        }
        BigInteger value = BigInteger.ZERO;
        for (int i = 0; i < 26; i++) {
            int digit = indexOf(Character.toUpperCase(text.charAt(i)));
            if (digit < 0) {
                throw new IllegalArgumentException("Ký tự không hợp lệ trong ULID");
            }
            value = value.shiftLeft(5).or(BigInteger.valueOf(digit));
        }
        if (value.bitLength() > 128) {
            throw new IllegalArgumentException("ULID vượt quá 128 bit");
        }
        byte[] raw = value.toByteArray();
        byte[] fixed = new byte[16];
        int copy = Math.min(raw.length, 16);
        System.arraycopy(raw, raw.length - copy, fixed, 16 - copy, copy);
        long msb = 0;
        long lsb = 0;
        for (int i = 0; i < 8; i++) {
            msb = (msb << 8) | (fixed[i] & 0xFFL);
            lsb = (lsb << 8) | (fixed[8 + i] & 0xFFL);
        }
        return new UUID(msb, lsb);
    }

    private static int indexOf(char c) {
        for (int i = 0; i < CROCKFORD.length; i++) {
            if (CROCKFORD[i] == c) {
                return i;
            }
        }
        return -1;
    }

    private static byte[] toBytes(UUID id) {
        byte[] bytes = new byte[16];
        long msb = id.getMostSignificantBits();
        long lsb = id.getLeastSignificantBits();
        for (int i = 0; i < 8; i++) {
            bytes[i] = (byte) (msb >>> (8 * (7 - i)));
            bytes[8 + i] = (byte) (lsb >>> (8 * (7 - i)));
        }
        return bytes;
    }
}
