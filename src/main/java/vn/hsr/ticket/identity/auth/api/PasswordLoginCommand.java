package vn.hsr.ticket.identity.auth.api;

/** Đăng nhập khách bằng SĐT và mật khẩu. */
public record PasswordLoginCommand(String tenantCode, String phone, String password, String channel,
                                   String deviceRef, String ipAddress, String requestId) {

    @Override
    public String toString() {
        return "PasswordLoginCommand[tenantCode=" + tenantCode + ", channel=" + channel + "]";
    }
}
