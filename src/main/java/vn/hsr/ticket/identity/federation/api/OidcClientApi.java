package vn.hsr.ticket.identity.federation.api;

import java.util.Map;

/**
 * Relying party OIDC dùng chung (SSO nhân viên qua authentik, webview đối tác): authorization code + PKCE, kiểm
 * id_token (chữ ký theo JWKS, iss, aud, hạn, nonce). Trả claim thô; ánh xạ sang thuộc tính nghiệp vụ là việc của
 * module gọi (theo {@link IdpConfigView#attributeMapping()}).
 */
public interface OidcClientApi {

    /**
     * @param forceReauthentication {@code true} (step-up): {@code prompt=login}, {@code max_age=0}
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException DEPENDENCY_UNAVAILABLE khi không đọc được discovery
     */
    String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce, String codeChallenge,
                            boolean forceReauthentication);

    /**
     * Đổi code lấy id_token và kiểm.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException UNAUTHENTICATED khi code hoặc id_token không hợp
     *         lệ, DEPENDENCY_UNAVAILABLE khi IdP không trả lời
     */
    OidcIdentity exchange(IdpConfigView idp, String redirectUri, String code, String codeVerifier,
                          String expectedNonce);

    /** Kiểm logout_token (chữ ký, iss, aud, events, không có nonce). Claim trống. */
    OidcIdentity verifyLogoutToken(IdpConfigView idp, String logoutToken);

    /**
     * Danh tính đã xác minh: {@code claims} là toàn bộ claim của id_token ({@code iat}/{@code exp} dạng
     * {@link java.time.Instant}, các claim thời gian khác như {@code auth_time} giữ dạng số giây).
     */
    record OidcIdentity(String issuer, String subject, Map<String, Object> claims) {

        @Override
        public String toString() {
            return "OidcIdentity[subject=" + subject + "]";
        }
    }
}
