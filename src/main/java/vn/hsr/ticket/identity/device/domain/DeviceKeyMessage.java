package vn.hsr.ticket.identity.device.domain;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Thông điệp app phải ký bằng khoá thiết bị. {@code purpose} nằm trong thông điệp nên chữ ký lấy ở bước
 * đăng ký không dùng lại được cho đăng nhập (và ngược lại).
 */
public final class DeviceKeyMessage {

    private static final String PREFIX = "idn-devkey-v1:";

    public enum Purpose { REGISTER, LOGIN }

    private DeviceKeyMessage() {
    }

    /** UTF-8 của {@code idn-devkey-v1:<purpose>:<challengeId>:<nonce>}. */
    public static byte[] of(Purpose purpose, String challengeId, String nonce) {
        return (PREFIX + purpose + ":" + challengeId + ":" + nonce).getBytes(UTF_8);
    }
}
