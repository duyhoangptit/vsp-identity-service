package vn.hsr.ticket.identity.mfa.api;

/** API công khai của module mfa (hiện là OTP qua SMS; TOTP, WebAuthn bổ sung sau). */
public interface MfaApi {

    /**
     * Sinh và gửi OTP.
     *
     * @param key   khoá ổn định của định danh (không phải SĐT thô)
     * @param phone SĐT E.164 để gửi
     */
    OtpIssued requestOtp(String key, String phone, OtpPurpose purpose);

    /** Xác thực OTP, dùng một lần. Ném OTP_INVALID, OTP_LOCKED. */
    void verifyOtp(String key, OtpPurpose purpose, String code);
}
