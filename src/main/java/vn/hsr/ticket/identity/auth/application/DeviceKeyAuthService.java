package vn.hsr.ticket.identity.auth.application;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.DeviceKeyAuthApi;
import vn.hsr.ticket.identity.auth.api.DeviceKeyBindCommand;
import vn.hsr.ticket.identity.auth.api.DeviceKeyLoginCommand;
import vn.hsr.ticket.identity.auth.domain.DeviceTrustPort;
import vn.hsr.ticket.identity.device.api.BindDeviceKeyCommand;
import vn.hsr.ticket.identity.device.api.BoundDevice;
import vn.hsr.ticket.identity.device.api.DeviceApi;
import vn.hsr.ticket.identity.device.api.DeviceChallengeView;
import vn.hsr.ticket.identity.device.api.DeviceKeyLogin;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.RateLimiterPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.token.api.TokenApi;

/**
 * Gắn khoá thiết bị và đăng nhập bằng khoá (CLAUDE.md mục 7.3). Module {@code device} kiểm challenge và chữ ký; lớp này
 * kiểm điều kiện token được gắn khoá và mở phiên khách. Đăng nhập bằng khoá không cấp device trust token: khoá đã là
 * bằng chứng thiết bị.
 */
public class DeviceKeyAuthService implements DeviceKeyAuthApi {

    /** policy {@code stepUp.maxAge} (mục 6): gắn khoá phải xác thực trong 10 phút gần nhất. */
    public static final Duration REAUTH_MAX_AGE = Duration.ofMinutes(10);
    /**
     * Hai yếu tố: thiết bị giữ khoá và sinh trắc/mã máy mở khoá.
     * TODO(attestation): nâng lên "3" khi có App Attest/Play Integrity chứng minh khoá đòi xác minh sinh trắc.
     */
    public static final String ACR_DEVICE_KEY = "2";
    static final int AUTH_LEVEL = 2;
    static final int MAX_PER_IP = 30;
    static final Duration IP_WINDOW = Duration.ofMinutes(5);

    private final DeviceApi devices;
    private final AccountApi accounts;
    private final TenantApi tenants;
    private final RateLimiterPort rateLimiter;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final LoginSessions loginSessions;

    public DeviceKeyAuthService(DeviceApi devices, AccountApi accounts, SessionApi sessions, TokenApi tokens,
                                TenantApi tenants, DeviceTrustPort deviceTrust, RateLimiterPort rateLimiter,
                                OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.devices = devices;
        this.accounts = accounts;
        this.tenants = tenants;
        this.rateLimiter = rateLimiter;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.loginSessions = new LoginSessions(sessions, tokens, deviceTrust, accounts, outbox, clock);
    }

    @Override
    public DeviceChallengeView registrationChallenge(DeviceKeyBindCommand.Caller caller) {
        requireBindable(caller);
        return devices.issueRegistrationChallenge(caller.userId(), caller.sessionId());
    }

    @Override
    public BoundDevice bind(DeviceKeyBindCommand c) {
        TenantView tenant = requireBindable(c.caller());
        return devices.bindKey(new BindDeviceKeyCommand(c.caller().userId(), tenant.id(), c.caller().sessionId(),
                c.challengeId(), c.deviceId(), c.platform(), c.deviceName(), c.publicKey(), c.signature()));
    }

    /** Thứ tự: phiên đầy đủ của realm khách, rồi đã qua OTP, rồi xác thực gần đây. */
    private TenantView requireBindable(DeviceKeyBindCommand.Caller caller) {
        if (caller == null || caller.userId() == null || caller.sessionId() == null) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        if (caller.scope() != null) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        TenantView tenant = tenants.requireByCode(caller.tenantCode());
        if (!"CUSTOMER".equals(tenant.realmType())) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        // Khoá thay được OTP ở các lần sau, nên chỉ gắn khi phiên này đã chứng minh giữ SĐT.
        if (caller.amr() == null || !caller.amr().contains("otp")) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        if (caller.authTime() == null || caller.authTime().plus(REAUTH_MAX_AGE).isBefore(clock.instant())) {
            throw new DomainException(IdentityError.REAUTH_REQUIRED);
        }
        return tenant;
    }

    @Override
    public DeviceChallengeView loginChallenge(String credentialId, String ipAddress) {
        limitByIp(ipAddress);
        return devices.issueLoginChallenge(credentialId);
    }

    @Override
    public AuthResult login(DeviceKeyLoginCommand c) {
        limitByIp(c.ipAddress());
        TenantView tenant = tenants.requireByCode(c.tenantCode());
        // Một transaction cho dấu "đã dùng" của khoá và phiên: sai realm, tài khoản khoá hay lỗi mở phiên đều rollback
        // lần ghi lên khoá và thiết bị.
        return unitOfWork.execute(() -> {
            DeviceKeyLogin verified = devices.verifyLogin(c.challengeId(), c.credentialId(), c.signature());
            if (verified.tenantId() != tenant.id()) {
                throw new DomainException(IdentityError.INVALID_CREDENTIALS);
            }
            AccountView account = accounts.findById(verified.userId())
                    .orElseThrow(() -> new DomainException(IdentityError.INVALID_CREDENTIALS));
            // Chỉ lộ trạng thái tài khoản sau khi chữ ký đúng.
            if (!account.active()) {
                throw new DomainException(IdentityError.ACCOUNT_LOCKED);
            }
            return loginSessions.start(account, tenant, c.channel(), null, c.requestId(), false, List.of("devkey"),
                    AUTH_LEVEL, ACR_DEVICE_KEY, false, null, verified.userDeviceId());
        });
    }

    /** Dùng chung cho {@code /challenge} và {@code /login}: dò chữ ký tốn một lượt ở mỗi bước. */
    private void limitByIp(String ipAddress) {
        if (ipAddress != null && !rateLimiter.tryAcquire("devkey-ip:" + ipAddress, MAX_PER_IP, IP_WINDOW)) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 300L);
        }
    }
}
