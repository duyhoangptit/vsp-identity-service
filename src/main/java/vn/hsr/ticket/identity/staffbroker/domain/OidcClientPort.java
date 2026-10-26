package vn.hsr.ticket.identity.staffbroker.domain;

import vn.hsr.ticket.identity.federation.api.IdpConfigView;

/** Giao tiếp OIDC với IdP (discovery, đổi code, kiểm id_token). Adapter dùng Nimbus. */
public interface OidcClientPort {

    /**
     * @param forceReauthentication {@code true} (step-up): yêu cầu IdP xác thực lại ngay cả khi đã có phiên
     *                              ({@code prompt=login}, {@code max_age=0})
     */
    String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce, String codeChallenge,
                            boolean forceReauthentication);

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException UNAUTHENTICATED khi code hoặc id_token không hợp
     *         lệ, DEPENDENCY_UNAVAILABLE khi IdP không trả lời
     */
    StaffIdentity exchange(IdpConfigView idp, String redirectUri, String code, String codeVerifier,
                           String expectedNonce);

    /** Kiểm logout_token (chữ ký, iss, aud, events) rồi trả người dùng cần đăng xuất. */
    LogoutSubject verifyLogoutToken(IdpConfigView idp, String logoutToken);
}
