package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.util.UUID;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import vn.hsr.ticket.identity.session.api.SessionApi;

/**
 * Từ chối access token của phiên đã thu hồi hoặc cấp trước mốc thu hồi theo người dùng (CLAUDE.md mục 5.3).
 * Không kiểm tra được denylist (Redis lỗi) thì fail-closed: ném {@link DependencyUnavailableAuthenticationException} để trả 503.
 */
public class SessionRevocationValidator implements OAuth2TokenValidator<Jwt> {

    static final String REVOKED = "session_revoked";

    private final SessionApi sessions;

    public SessionRevocationValidator(SessionApi sessions) {
        this.sessions = sessions;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        UUID sid;
        UUID uid;
        try {
            sid = UUID.fromString(jwt.getClaimAsString("sid"));
            uid = UUID.fromString(jwt.getSubject());
        } catch (RuntimeException e) {
            return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "thiếu sid hoặc sub", null));
        }
        if (jwt.getIssuedAt() == null) {
            return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "thiếu iat", null));
        }
        boolean revoked;
        try {
            revoked = sessions.isTokenRevoked(sid, uid, jwt.getIssuedAt());
        } catch (RuntimeException e) {
            throw new DependencyUnavailableAuthenticationException("dependency_unavailable", e);
        }
        return revoked
                ? OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", REVOKED, null))
                : OAuth2TokenValidatorResult.success();
    }
}
