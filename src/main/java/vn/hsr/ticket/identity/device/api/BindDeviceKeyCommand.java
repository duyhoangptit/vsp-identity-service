package vn.hsr.ticket.identity.device.api;

import java.util.UUID;

/**
 * Gắn khoá thiết bị cho người dùng đang đăng nhập.
 *
 * @param deviceId   id cài đặt app (không phải IMEI); server chỉ lưu SHA-256
 * @param deviceName tên hiển thị, tối đa 64 ký tự, không ghi log và không đưa vào sự kiện
 * @param publicKey  SPKI DER của khoá EC P-256, base64url không padding
 * @param signature  chữ ký ECDSA DER trên thông điệp {@code REGISTER}, base64url không padding
 */
public record BindDeviceKeyCommand(UUID userId, int tenantId, UUID sessionId, String challengeId, String deviceId,
                                   DevicePlatform platform, String deviceName, String publicKey, String signature) {

    @Override
    public String toString() {
        return "BindDeviceKeyCommand[userId=" + userId + ", sessionId=" + sessionId + ", platform=" + platform + "]";
    }
}
