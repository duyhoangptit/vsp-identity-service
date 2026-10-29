package vn.hsr.ticket.identity.auth.api;

/**
 * Đăng nhập bằng khoá thiết bị.
 *
 * @param tenantCode tenant khách hiện hành (controller lấy từ cấu hình); khoá thuộc realm khác thì bị từ chối
 * @param signature  chữ ký ECDSA DER trên thông điệp {@code LOGIN}, base64url không padding
 */
public record DeviceKeyLoginCommand(String tenantCode, String challengeId, String credentialId, String signature,
                                    String channel, String ipAddress, String requestId) {

    @Override
    public String toString() {
        return "DeviceKeyLoginCommand[channel=" + channel + "]";
    }
}
