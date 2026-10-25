package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.ContactType;
import vn.hsr.ticket.identity.mfa.api.OtpIssued;

/**
 * Khách thêm hoặc đổi SĐT/email ({@code POST /api/v1/me/identifiers}). Thao tác nhạy cảm: token phải được cấp từ lần
 * đăng nhập trong {@code REAUTH_MAX_AGE} gần nhất (claim {@code auth_time}), và giá trị mới phải xác thực bằng OTP gửi
 * tới chính nó.
 */
public interface IdentifierChangeApi {

    /**
     * Gửi OTP tới giá trị mới.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException REAUTH_REQUIRED, VALIDATION_FAILED, IDENTIFIER_EXISTS,
     *         FORBIDDEN (nhân viên), RATE_LIMITED
     */
    OtpIssued requestOtp(UUID userId, Instant authTime, ContactType type, String value);

    /** Kiểm OTP rồi đặt giá trị mới, phát {@code identity.user.contact_changed.v1}. */
    void change(UUID userId, Instant authTime, ContactType type, String value, String otp);
}
