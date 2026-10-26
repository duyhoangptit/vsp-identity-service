package vn.hsr.ticket.identity.auth.api;

import java.time.Instant;
import java.util.List;
import vn.hsr.ticket.identity.account.api.ConsentAcceptance;

/**
 * Đăng nhập khách bằng Google/Apple qua SDK trên app (CLAUDE.md mục 7.5, 8.1). Mạng xã hội không thay được SĐT
 * (BR-099): lần đầu phải xác thực SĐT bằng OTP rồi mới liên kết vào tài khoản sẵn có hoặc đăng ký mới.
 */
public interface SocialLoginApi {

    /** Nonce dùng một lần cho SDK. */
    SocialNonce issueNonce();

    /**
     * Đổi id_token. Đã liên kết thì đăng nhập ({@code amr=[fed]}); chưa liên kết thì ném SOCIAL_LINK_REQUIRED kèm
     * {@code socialTicket}.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException CHALLENGE_EXPIRED (nonce), INVALID_CREDENTIALS,
     *         VALIDATION_FAILED (provider lạ), SOCIAL_LINK_REQUIRED, ACCOUNT_LOCKED
     */
    AuthResult exchange(ExchangeCommand command);

    /**
     * Hoàn tất lần đầu: OTP của SĐT chứng minh sở hữu; SĐT có tài khoản thì liên kết, chưa có thì đăng ký (cần consent).
     * Đăng nhập luôn với {@code amr=[fed, otp]}.
     */
    AuthResult complete(CompleteCommand command);

    record SocialNonce(String nonce, Instant expiresAt) {
    }

    record ExchangeCommand(String tenantCode, String provider, String idToken, String nonce, String channel,
                           String deviceRef, String ipAddress, String requestId) {

        @Override
        public String toString() {
            return "ExchangeCommand[provider=" + provider + "]";
        }
    }

    record CompleteCommand(String tenantCode, String socialTicket, String phone, String otp,
                           List<ConsentAcceptance> consents, String channel, String deviceRef, String ipAddress,
                           String requestId) {

        @Override
        public String toString() {
            return "CompleteCommand[]";
        }
    }
}
