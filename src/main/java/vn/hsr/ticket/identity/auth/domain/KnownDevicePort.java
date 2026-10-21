package vn.hsr.ticket.identity.auth.domain;

import java.time.Duration;
import java.util.UUID;

/**
 * Thiết bị người dùng đã đăng nhập thành công trước đây. Tạm lưu ở Redis cho tới khi module device có bảng
 * {@code user_device}; mất Redis thì thiết bị cũ bị coi là mới và chỉ phải qua MFA một lần nữa.
 */
public interface KnownDevicePort {

    boolean isKnown(UUID userId, String deviceRef);

    void remember(UUID userId, String deviceRef, Duration ttl);
}
