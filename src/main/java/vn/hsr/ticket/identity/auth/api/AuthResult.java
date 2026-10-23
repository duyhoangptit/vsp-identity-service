package vn.hsr.ticket.identity.auth.api;

import java.util.UUID;
import vn.hsr.ticket.identity.token.api.TokenPair;

/**
 * {@code tokens} null và {@code mfaChallenge} có giá trị khi đăng nhập cần MFA (HTTP 202). {@code deviceTrustToken}
 * có giá trị khi lần đăng nhập đã qua OTP: client lưu bí mật và gửi lại ở lần đăng nhập mật khẩu sau.
 */
public record AuthResult(UUID userId, boolean newUser, TokenPair tokens, MfaChallenge mfaChallenge,
                         String deviceTrustToken) {

    public AuthResult(UUID userId, boolean newUser, TokenPair tokens) {
        this(userId, newUser, tokens, null, null);
    }

    public AuthResult(UUID userId, boolean newUser, TokenPair tokens, MfaChallenge mfaChallenge) {
        this(userId, newUser, tokens, mfaChallenge, null);
    }

    public boolean mfaRequired() {
        return mfaChallenge != null;
    }
}
