package vn.hsr.ticket.identity.staffbroker.api;

import vn.hsr.ticket.identity.token.api.TokenPair;

/** SSO nhân viên: identity-service là OIDC relying party của authentik (CLAUDE.md mục 7.4). */
public interface StaffBrokerApi {

    /**
     * Bắt đầu đăng nhập: sinh state, nonce, PKCE và trả URL chuyển hướng sang authentik.
     *
     * @param channel {@code BO} hoặc {@code POS}
     */
    String beginLogin(String channel);

    /**
     * Hoàn tất đăng nhập từ callback: đổi code, kiểm id_token (chữ ký, iss, aud, nonce, hạn, {@code amr} có
     * {@code mfa}), tạo tài khoản lần đầu (JIT), đồng bộ hồ sơ, cấp vai trò tự động theo group, mở phiên.
     *
     * @return mã dùng một lần (60 giây) để SPA đổi lấy token qua {@link #exchange}; không chứa token
     */
    String completeLogin(String code, String state);

    /**
     * Bắt đầu xác thực lại (step-up) cho phiên nhân viên đang đăng nhập: trả URL sang IdP buộc đăng nhập lại và MFA.
     * Callback ({@link #completeLogin}) cập nhật {@code auth_time} của chính phiên đó, không mở phiên mới.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException SESSION_REVOKED nếu phiên không còn, FORBIDDEN nếu
     *         không phải phiên nhân viên của người gọi
     */
    String beginStepUp(java.util.UUID sessionId, java.util.UUID userId);

    /** Đổi mã một lần lấy cặp token của phiên vừa tạo (hoặc vừa xác thực lại). */
    TokenPair exchange(String ssoCode);

    /** Back-channel logout từ authentik: thu hồi mọi phiên của nhân viên. Idempotent, bỏ qua người lạ. */
    void backchannelLogout(String logoutToken);
}
