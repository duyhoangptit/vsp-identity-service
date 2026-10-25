package vn.hsr.ticket.identity.mfa.api;

/** API công khai của module mfa (hiện là OTP qua SMS; TOTP, WebAuthn bổ sung sau). */
public interface MfaApi {

    /**
     * Sinh và gửi OTP qua kênh mong muốn cấu hình cho loại nơi nhận (SĐT hoặc email).
     *
     * @param key khoá ổn định của định danh (không phải SĐT/email thô)
     * @param to  nơi nhận
     */
    OtpIssued requestOtp(String key, OtpRecipient to, OtpPurpose purpose);

    /** Xác thực OTP, dùng một lần. Ném OTP_INVALID, OTP_LOCKED. */
    void verifyOtp(String key, OtpPurpose purpose, String code);
}
