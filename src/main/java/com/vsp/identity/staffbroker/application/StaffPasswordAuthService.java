package com.vsp.identity.staffbroker.application;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.account.api.AccountView;
import com.vsp.identity.auth.api.LoginFailedPayload;
import com.vsp.identity.auth.api.LoginSucceededPayload;
import com.vsp.identity.credential.api.CredentialApi;
import com.vsp.identity.policy.api.PolicyApi;
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.policy.api.TenantPolicy;
import com.vsp.identity.policy.api.TenantView;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.session.api.OpenSessionCommand;
import com.vsp.identity.session.api.SessionApi;
import com.vsp.identity.session.api.SessionView;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.shared.port.RateLimiterPort;
import com.vsp.identity.shared.port.UnitOfWorkPort;
import com.vsp.identity.staffbroker.api.StaffPasswordAuthApi;
import com.vsp.identity.staffbroker.api.StaffPasswordLoginCommand;
import com.vsp.identity.staffbroker.domain.StaffNames;
import com.vsp.identity.staffbroker.domain.StaffProfileRepository;
import com.vsp.identity.token.api.TokenApi;
import com.vsp.identity.token.api.TokenPair;

/**
 * Đăng nhập nhân viên bằng mã NV + mật khẩu (phương thức thứ hai bên cạnh SSO), bật bằng {@code password.enabled}
 * của policy realm nhân viên. Không có yếu tố thứ hai: phiên {@code amr=[pwd]}, {@code acr=1} và không kích hoạt vai
 * trò chờ MFA. {@code countsAsMfa} (cấu hình {@code identity.staff-password.counts-as-mfa}, CHỈ máy dev) coi lần đăng
 * nhập này như đã MFA để test được vai trò nhạy cảm.
 */
public class StaffPasswordAuthService implements StaffPasswordAuthApi {

    static final String METHOD = "pwd";
    static final Duration STAFF_SESSION = Duration.ofHours(8);
    static final Set<String> CHANNELS = Set.of("BO", "POS");

    private final String staffTenant;
    private final boolean countsAsMfa;
    private final StaffProfileRepository profiles;
    private final CredentialApi credentials;
    private final AccountApi accounts;
    private final RbacApi rbac;
    private final SessionApi sessions;
    private final TokenApi tokens;
    private final TenantApi tenants;
    private final PolicyApi policies;
    private final RateLimiterPort rateLimiter;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public StaffPasswordAuthService(String staffTenant, boolean countsAsMfa, StaffProfileRepository profiles,
                                    CredentialApi credentials, AccountApi accounts, RbacApi rbac, SessionApi sessions,
                                    TokenApi tokens, TenantApi tenants, PolicyApi policies, RateLimiterPort rateLimiter,
                                    OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.staffTenant = staffTenant;
        this.countsAsMfa = countsAsMfa;
        this.profiles = profiles;
        this.credentials = credentials;
        this.accounts = accounts;
        this.rbac = rbac;
        this.sessions = sessions;
        this.tokens = tokens;
        this.tenants = tenants;
        this.policies = policies;
        this.rateLimiter = rateLimiter;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public TokenPair login(StaffPasswordLoginCommand command) {
        TenantPolicy policy = requirePasswordEnabled();
        String channel = command.channel() == null ? "BO" : command.channel();
        if (!CHANNELS.contains(channel)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        String code = StaffNames.employeeCode(command.employeeCode());
        if (code == null || command.password() == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        if (command.ipAddress() != null
                && !rateLimiter.tryAcquire("staff-login-ip:" + command.ipAddress(), 30, Duration.ofMinutes(5))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 300L);
        }
        if (!rateLimiter.tryAcquire("staff-login-id:" + code, 10, Duration.ofMinutes(15))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 900L);
        }
        TenantView tenant = tenants.requireByCode(staffTenant);
        UUID userId = profiles.findUserIdByEmployeeCode(code).orElse(null);
        if (userId == null) {
            credentials.burn(command.password());
            throw loginFailed(null, tenant, channel, command.requestId(), "UNKNOWN_IDENTIFIER");
        }
        // verify trả false cả khi chưa có mật khẩu; khoá thì tự ném IDN-4231.
        if (!credentials.verify(userId, command.password())) {
            throw loginFailed(userId, tenant, channel, command.requestId(), "BAD_CREDENTIALS");
        }
        // Chỉ lộ trạng thái tài khoản sau khi mật khẩu đúng. Tài khoản tạo trước chưa kích hoạt (PENDING) cũng dừng ở đây.
        AccountView account = accounts.findById(userId)
                .orElseThrow(() -> new DomainException(IdentityError.INVALID_CREDENTIALS));
        if (!account.active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        SessionView session = unitOfWork.execute(() -> {
            if (countsAsMfa) {
                rbac.activatePendingMfa(userId);
            }
            SessionView opened = sessions.open(new OpenSessionCommand(userId, tenant.id(), channel, null, amr(),
                    level(), Objects.requireNonNullElse(policy.session().absoluteTtl(), STAFF_SESSION)));
            accounts.recordLogin(userId);
            outbox.append(OutboxPort.OutboxMessage.of("AuthSession", opened.id().toString(), Topics.LOGIN_SUCCEEDED,
                    "LoginSucceeded", new LoginSucceededPayload(userId, opened.id(), tenant.code(), channel, METHOD,
                            command.requestId(), clock.instant())));
            return opened;
        });
        return tokens.issue(session, acr());
    }

    @Override
    public TokenPair stepUp(UUID sessionId, UUID userId, String password) {
        requirePasswordEnabled();
        SessionView session = sessions.findActive(sessionId)
                .orElseThrow(() -> new DomainException(IdentityError.SESSION_REVOKED));
        TenantView tenant = tenants.requireByCode(staffTenant);
        if (!session.userId().equals(userId) || session.tenantId() != tenant.id()) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        // Chỉ cho phiên mở bằng mật khẩu: phiên SSO phải xác thực lại ở IdP (MFA), không được hạ xuống mật khẩu.
        if (!session.authMethods().contains(METHOD)) {
            throw new DomainException(IdentityError.FORBIDDEN, "Phiên này xác thực lại qua SSO");
        }
        if (password == null || !credentials.verify(userId, password)) {
            throw new DomainException(IdentityError.STEP_UP_FAILED);
        }
        unitOfWork.run(() -> {
            if (!sessions.reauthenticate(sessionId)) {
                throw new DomainException(IdentityError.SESSION_REVOKED);
            }
            outbox.append(OutboxPort.OutboxMessage.of("AuthSession", sessionId.toString(), Topics.LOGIN_SUCCEEDED,
                    "LoginSucceeded", new LoginSucceededPayload(userId, sessionId, tenant.code(), session.channel(),
                            METHOD, null, clock.instant())));
        });
        SessionView refreshed = sessions.findActive(sessionId)
                .orElseThrow(() -> new DomainException(IdentityError.SESSION_REVOKED));
        return tokens.issue(refreshed, acr());
    }

    private TenantPolicy requirePasswordEnabled() {
        TenantPolicy policy = policies.forTenantCode(staffTenant);
        if (!policy.password().enabled()) {
            throw new DomainException(IdentityError.FORBIDDEN, "Đăng nhập bằng mật khẩu chưa được bật");
        }
        return policy;
    }

    private List<String> amr() {
        return countsAsMfa ? List.of(METHOD, "mfa") : List.of(METHOD);
    }

    private int level() {
        return countsAsMfa ? 2 : 1;
    }

    private String acr() {
        return String.valueOf(level());
    }

    private DomainException loginFailed(UUID userId, TenantView tenant, String channel, String requestId,
                                        String reason) {
        unitOfWork.run(() -> outbox.append(OutboxPort.OutboxMessage.of("UserAccount",
                userId == null ? tenant.code() : userId.toString(), Topics.LOGIN_FAILED, "LoginFailed",
                new LoginFailedPayload(userId, tenant.code(), channel, METHOD, reason, requestId, clock.instant()))));
        return new DomainException(IdentityError.INVALID_CREDENTIALS);
    }
}
