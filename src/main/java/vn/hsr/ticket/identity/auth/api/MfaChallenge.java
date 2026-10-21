package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.List;

/** Đăng nhập cần thêm một yếu tố: client gửi {@code mfaToken} cùng mã OTP tới {@code /auth/mfa/verify}. */
public record MfaChallenge(String mfaToken, List<String> methods, Instant expiresAt) {

    @Override
    public String toString() {
        return "MfaChallenge[methods=" + methods + ", expiresAt=" + expiresAt + "]";
    }
}
