package vn.hsr.ticket.identity.auth.domain;

import java.time.Duration;
import java.util.Optional;

/**
 * Trạng thái ngắn hạn của đăng nhập mạng xã hội, chỉ lưu băm của nonce và vé.
 * <ul>
 *   <li>nonce: server cấp, app đưa vào SDK, dùng một lần khi đổi id_token (chống phát lại id_token bị lộ);</li>
 *   <li>vé liên kết: danh tính mạng xã hội đã xác minh nhưng chưa gắn tài khoản, chờ xác thực SĐT bằng OTP.</li>
 * </ul>
 */
public interface SocialFlowStorePort {

    void putNonce(String nonce, Duration ttl);

    /** @return {@code true} nếu nonce còn hiệu lực; nonce bị xoá nguyên tử. */
    boolean takeNonce(String nonce);

    void putTicket(String ticket, SocialIdentity identity, Duration ttl);

    /** Đọc vé mà không xoá (để kiểm trước khi tiêu thụ OTP). */
    Optional<SocialIdentity> peekTicket(String ticket);

    /** Đọc và xoá vé nguyên tử. */
    Optional<SocialIdentity> takeTicket(String ticket);
}
