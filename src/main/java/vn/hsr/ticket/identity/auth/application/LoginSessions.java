package vn.hsr.ticket.identity.auth.application;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.LoginSucceededPayload;
import vn.hsr.ticket.identity.auth.domain.DeviceTrustPort;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.token.api.TokenApi;
import vn.hsr.ticket.identity.token.api.TokenPair;

/** Mở phiên khách, cấp token, ghi lần đăng nhập và sự kiện: dùng chung cho mọi cách đăng nhập của khách. */
final class LoginSessions {

    static final Duration CUSTOMER_SESSION = Duration.ofDays(30);
    static final Duration DEVICE_TRUST_TTL = Duration.ofDays(180);

    private final SessionApi sessions;
    private final TokenApi tokens;
    private final DeviceTrustPort devices;
    private final AccountApi accounts;
    private final OutboxPort outbox;
    private final Clock clock;

    LoginSessions(SessionApi sessions, TokenApi tokens, DeviceTrustPort devices, AccountApi accounts,
                  OutboxPort outbox, Clock clock) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.devices = devices;
        this.accounts = accounts;
        this.outbox = outbox;
        this.clock = clock;
    }

    /**
     * Gọi bên trong transaction của use case.
     *
     * @param trustDevice {@code true} khi lần đăng nhập này đã chứng minh giữ SĐT (OTP): cấp device trust token để
     *                    lần sau đăng nhập mật khẩu trên thiết bị này không phải MFA
     */
    AuthResult start(AccountView account, TenantView tenant, String channel, String deviceRef, String requestId,
                     boolean newUser, List<String> amr, int authLevel, String acr, boolean trustDevice) {
        return start(account, tenant, channel, deviceRef, requestId, newUser, amr, authLevel, acr, trustDevice, null);
    }

    /** @param scope phạm vi hạn chế của phiên (webview đối tác); null là phiên đầy đủ */
    AuthResult start(AccountView account, TenantView tenant, String channel, String deviceRef, String requestId,
                     boolean newUser, List<String> amr, int authLevel, String acr, boolean trustDevice,
                     String scope) {
        return start(account, tenant, channel, deviceRef, requestId, newUser, amr, authLevel, acr, trustDevice, scope,
                null);
    }

    /** @param userDeviceId thiết bị đã gắn khoá mở phiên này (đăng nhập bằng khoá thiết bị); null nếu không có */
    AuthResult start(AccountView account, TenantView tenant, String channel, String deviceRef, String requestId,
                     boolean newUser, List<String> amr, int authLevel, String acr, boolean trustDevice,
                     String scope, UUID userDeviceId) {
        // Token refresh ghi Redis trong transaction; DB rollback thì token mồ côi chỉ dẫn tới SESSION_REVOKED.
        SessionView session = sessions.open(new OpenSessionCommand(account.id(), tenant.id(), channel, deviceRef,
                amr, authLevel, CUSTOMER_SESSION, scope, userDeviceId));
        TokenPair pair = tokens.issue(session, acr);
        // Ghi Redis trong transaction; DB rollback thì token mồ côi không bao giờ tới tay client.
        String deviceTrustToken = trustDevice ? devices.issue(account.id(), DEVICE_TRUST_TTL) : null;
        accounts.recordLogin(account.id());
        outbox.append(OutboxPort.OutboxMessage.of("AuthSession", session.id().toString(), Topics.LOGIN_SUCCEEDED,
                "LoginSucceeded", new LoginSucceededPayload(account.id(), session.id(), tenant.code(), channel,
                        String.join("+", amr), requestId, clock.instant())));
        return new AuthResult(account.id(), newUser, pair, null, deviceTrustToken);
    }
}
