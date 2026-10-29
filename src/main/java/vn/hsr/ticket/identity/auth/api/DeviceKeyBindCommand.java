package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import vn.hsr.ticket.identity.device.api.DevicePlatform;

/**
 * Gắn khoá thiết bị cho người dùng đang đăng nhập. Các trường khoá giống
 * {@link vn.hsr.ticket.identity.device.api.BindDeviceKeyCommand}.
 *
 * @param caller người gọi, controller dựng từ access token
 */
public record DeviceKeyBindCommand(Caller caller, String challengeId, String deviceId, DevicePlatform platform,
                                   String deviceName, String publicKey, String signature) {

    /**
     * Lấy từ access token: {@code sub}, {@code sid}, tenant theo {@code iss}, {@code amr}, {@code auth_time} (null nếu
     * thiếu), {@code scope}.
     */
    public record Caller(UUID userId, UUID sessionId, String tenantCode, List<String> amr, Instant authTime,
                         String scope) {
    }

    @Override
    public String toString() {
        return "DeviceKeyBindCommand[userId=" + (caller == null ? null : caller.userId()) + ", platform=" + platform
                + "]";
    }
}
