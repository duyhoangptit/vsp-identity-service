package com.vsp.identity.auth.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.account.api.ContactType;
import com.vsp.identity.account.api.EmailAddress;
import com.vsp.identity.account.api.PhoneNumber;
import com.vsp.identity.auth.api.IdentifierChangeApi;
import com.vsp.identity.mfa.api.MfaApi;
import com.vsp.identity.mfa.api.OtpIssued;
import com.vsp.identity.mfa.api.OtpPurpose;
import com.vsp.identity.mfa.api.OtpRecipient;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.port.RateLimiterPort;

/**
 * OTP gắn với cả người dùng và giá trị mới (khoá {@code chg:<uid>:<blind index>}): mã gửi cho người này không dùng
 * được để gán giá trị đó cho tài khoản khác. Không gộp hai module trong một transaction: OTP đã tiêu thụ mà bước ghi
 * lỗi (vd tài khoản khác vừa lấy giá trị) thì người dùng xin OTP mới.
 * TODO(contact-alert): báo cho SĐT/email cũ khi định danh bị đổi (chống chiếm tài khoản), cần mẫu tin của notification.
 */
public class IdentifierChangeService implements IdentifierChangeApi {

    /** policy {@code stepUp.maxAge} (mục 6); phiên làm mới bằng refresh token giữ nguyên {@code auth_time}. */
    static final Duration REAUTH_MAX_AGE = Duration.ofMinutes(10);
    static final int MAX_REQUESTS_PER_HOUR = 5;

    private final AccountApi accounts;
    private final MfaApi mfa;
    private final RateLimiterPort rateLimiter;
    private final Clock clock;

    public IdentifierChangeService(AccountApi accounts, MfaApi mfa, RateLimiterPort rateLimiter, Clock clock) {
        this.accounts = accounts;
        this.mfa = mfa;
        this.rateLimiter = rateLimiter;
        this.clock = clock;
    }

    @Override
    public OtpIssued requestOtp(UUID userId, Instant authTime, ContactType type, String value) {
        requireRecentAuth(authTime);
        String normalized = normalize(type, value);
        if (!rateLimiter.tryAcquire("idchg:" + userId, MAX_REQUESTS_PER_HOUR, Duration.ofHours(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 3600L);
        }
        accounts.ensureContactChangeable(userId, type, normalized);
        String key = otpKey(userId, type, normalized);
        OtpRecipient to = switch (type) {
            case PHONE -> OtpRecipient.phone(normalized);
            case EMAIL -> OtpRecipient.email(normalized);
        };
        return mfa.requestOtp(key, to, OtpPurpose.IDENTIFIER_CHANGE);
    }

    @Override
    public void change(UUID userId, Instant authTime, ContactType type, String value, String otp) {
        requireRecentAuth(authTime);
        String normalized = normalize(type, value);
        mfa.verifyOtp(otpKey(userId, type, normalized), OtpPurpose.IDENTIFIER_CHANGE, otp);
        accounts.changeContact(userId, type, normalized);
    }

    private void requireRecentAuth(Instant authTime) {
        if (authTime == null || authTime.plus(REAUTH_MAX_AGE).isBefore(clock.instant())) {
            throw new DomainException(IdentityError.REAUTH_REQUIRED);
        }
    }

    private String otpKey(UUID userId, ContactType type, String normalized) {
        return "chg:" + userId + ":" + accounts.contactKey(userId, type, normalized);
    }

    private static String normalize(ContactType type, String value) {
        if (type == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        return switch (type) {
            case PHONE -> PhoneNumber.parse(value).e164();
            case EMAIL -> EmailAddress.parse(value).value();
        };
    }
}
