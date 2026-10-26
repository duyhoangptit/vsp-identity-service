package vn.hsr.ticket.identity.auth.domain;

/** Kiểm id_token do SDK Google/Apple trên app cấp. */
public interface SocialTokenVerifierPort {

    /**
     * Kiểm chữ ký (JWKS của provider), {@code iss}, {@code aud} (client id cấu hình), hạn và {@code nonce}.
     *
     * @param nonce nonce thô server đã cấp; Apple chứa SHA-256 của nonce trong id_token
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException INVALID_CREDENTIALS khi token không hợp lệ,
     *         DEPENDENCY_UNAVAILABLE khi provider chưa cấu hình hoặc không lấy được JWKS
     */
    SocialIdentity verify(String provider, String idToken, String nonce);
}
