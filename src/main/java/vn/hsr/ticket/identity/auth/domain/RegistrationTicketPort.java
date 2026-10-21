package vn.hsr.ticket.identity.auth.domain;

import java.time.Duration;

/**
 * Vé đăng ký ngắn hạn, dùng một lần, gắn với một định danh đã xác thực OTP. Cho phép khách mới đăng ký mà không phải
 * xin OTP thứ hai sau khi {@code /otp/verify} phát hiện SĐT chưa có tài khoản.
 */
public interface RegistrationTicketPort {

    void store(String ticket, String identifierKey, Duration ttl);

    /** @return true nếu vé tồn tại và thuộc đúng định danh; vé bị xoá nguyên tử. Vé của định danh khác giữ nguyên. */
    boolean consume(String ticket, String identifierKey);
}
