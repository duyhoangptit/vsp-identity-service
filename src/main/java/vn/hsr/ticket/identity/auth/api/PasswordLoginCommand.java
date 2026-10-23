package vn.hsr.ticket.identity.auth.api;

/**
 * Đăng nhập khách bằng SĐT và mật khẩu. {@code deviceRef} chỉ là metadata phiên; bỏ qua MFA chỉ dựa vào
 * {@code deviceTrustToken} do server cấp.
 */
public record PasswordLoginCommand(String tenantCode, String phone, String password, String channel,
                                   String deviceRef, String deviceTrustToken, String ipAddress, String requestId) {

    @Override
    public String toString() {
        return "PasswordLoginCommand[tenantCode=" + tenantCode + ", channel=" + channel + "]";
    }
}
