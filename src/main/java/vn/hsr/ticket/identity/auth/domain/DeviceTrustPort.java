package vn.hsr.ticket.identity.auth.domain;

import java.time.Duration;
import java.util.UUID;

/**
 * "Ghi nhớ thiết bị": token bí mật do server sinh sau khi người dùng chứng minh giữ SĐT (OTP), client giữ trong
 * Keychain/Keystore và gửi lại khi đăng nhập mật khẩu để không phải MFA. Server chỉ lưu băm. Thay cho việc tin
 * {@code deviceRef} do client tự khai. Tạm lưu ở Redis cho tới khi module device có bảng {@code user_device}; mất
 * Redis thì mọi thiết bị bị coi là mới và chỉ phải MFA một lần nữa.
 */
public interface DeviceTrustPort {

    /** Sinh token mới cho người dùng, trả token thô (chỉ trả về client một lần). */
    String issue(UUID userId, Duration ttl);

    /** {@code token} null, sai, hết hạn hoặc của người dùng khác đều trả {@code false}. */
    boolean isTrusted(UUID userId, String token);

    /** Bỏ tin cậy mọi thiết bị của người dùng (quên mật khẩu, đăng xuất mọi nơi). */
    void revokeAll(UUID userId);
}
