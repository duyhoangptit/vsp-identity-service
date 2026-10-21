package vn.hsr.ticket.identity.auth.api;

import java.util.UUID;
import vn.hsr.ticket.identity.token.api.TokenPair;

/** {@code tokens} null và {@code mfaChallenge} có giá trị khi đăng nhập cần MFA (HTTP 202). */
public record AuthResult(UUID userId, boolean newUser, TokenPair tokens, MfaChallenge mfaChallenge) {

    public AuthResult(UUID userId, boolean newUser, TokenPair tokens) {
        this(userId, newUser, tokens, null);
    }

    public boolean mfaRequired() {
        return mfaChallenge != null;
    }
}
