package vn.hsr.ticket.identity.mfa.domain;

import java.time.Duration;

/**
 * Quy tắc OTP (BR-100): sai 3 lần thì khoá 30 phút (IDN-4233). SRS còn một chỗ ghi 5 lần; mặc định theo thiết kế
 * đã chốt (3), cấu hình được qua {@code identity.otp.max-attempts} cho tới khi nghiệp vụ xác nhận (CLAUDE.md mục 11).
 */
public record OtpPolicy(int length, Duration ttl, int maxAttempts, Duration resendCooldown, int maxSendsPerHour,
                        Duration lockDuration) {

    public static OtpPolicy defaults() {
        return new OtpPolicy(6, Duration.ofMinutes(5), 3, Duration.ofSeconds(60), 5, Duration.ofMinutes(30));
    }
}
