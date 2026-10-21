package vn.hsr.ticket.identity.auth.api;

/** Đăng nhập khách đã có tài khoản bằng SĐT và OTP. SĐT chưa đăng ký thì ném ACCOUNT_NOT_REGISTERED. */
public record OtpLoginCommand(String tenantCode, String phone, String otp, String channel, String deviceRef,
                              String ipAddress, String requestId) {
}
