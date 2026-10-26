package vn.hsr.ticket.identity.auth.api;

import java.util.List;
import vn.hsr.ticket.identity.account.api.ConsentAcceptance;

/**
 * Đăng nhập khi người dùng mở webview trong app đối tác (MoMo, GPBank; CLAUDE.md mục 8.1, EP-08-F-002 2b). Đối tác là
 * OIDC provider; Identity tin SĐT đối tác đã xác thực để khớp tài khoản, bù lại phiên chỉ có scope
 * {@code booking:self}, {@code acr=1}, không cấp device trust token.
 */
public interface PartnerLoginApi {

    /**
     * @return URL chuyển hướng sang trang đăng nhập/đồng ý của đối tác
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND nếu kênh chưa được cấu hình hoặc đã tắt
     */
    String beginLogin(String tenantCode, String channel);

    /**
     * Đổi code của đối tác. Đã liên kết, hoặc SĐT đã có tài khoản: đăng nhập. SĐT chưa có tài khoản: ném
     * CONSENT_REQUIRED kèm {@code partnerTicket} để SPA hiện màn đồng ý rồi gọi {@link #register}.
     */
    AuthResult complete(CallbackCommand command);

    /** Đăng ký tài khoản cho người dùng đối tác lần đầu, kèm consent. */
    AuthResult register(RegisterCommand command);

    record CallbackCommand(String tenantCode, String channel, String code, String state, String deviceRef,
                           String ipAddress, String requestId) {

        @Override
        public String toString() {
            return "CallbackCommand[channel=" + channel + "]";
        }
    }

    record RegisterCommand(String tenantCode, String channel, String partnerTicket, List<ConsentAcceptance> consents,
                           String deviceRef, String ipAddress, String requestId) {

        @Override
        public String toString() {
            return "RegisterCommand[channel=" + channel + "]";
        }
    }
}
