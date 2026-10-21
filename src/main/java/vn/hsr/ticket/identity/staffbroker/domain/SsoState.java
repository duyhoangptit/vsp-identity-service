package vn.hsr.ticket.identity.staffbroker.domain;

/** Trạng thái một lần đăng nhập SSO đang chờ callback. */
public record SsoState(String nonce, String codeVerifier, String channel) {
}
