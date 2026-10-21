package vn.hsr.ticket.identity.token.api;

import vn.hsr.ticket.identity.session.api.SessionView;

public interface TokenApi {

    /** Cấp cặp token cho phiên mới mở. */
    TokenPair issue(SessionView session, String acr);

    /**
     * Xoay refresh token. Ném REFRESH_TOKEN_INVALID khi token sai, hết hạn hoặc bị tái sử dụng
     * (tái sử dụng còn thu hồi toàn bộ phiên và phát sự kiện).
     */
    TokenPair refresh(String refreshToken);

    /**
     * Thu hồi refresh token của phiên {@code expectedSessionId} (đăng xuất). Idempotent: token không còn tồn tại thì
     * bỏ qua. Ném REFRESH_TOKEN_INVALID nếu token thuộc phiên khác (không thu hồi gì).
     */
    void revokeRefreshToken(String refreshToken, java.util.UUID expectedSessionId);
}
