package vn.hsr.ticket.identity.staffbroker.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.auth.api.LoginSucceededPayload;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.policy.api.PolicyApi;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.PiiCipherPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.staffbroker.api.StaffBrokerApi;
import vn.hsr.ticket.identity.staffbroker.domain.GroupRoleMappingRepository;
import vn.hsr.ticket.identity.staffbroker.domain.LogoutSubject;
import vn.hsr.ticket.identity.staffbroker.domain.OidcClientPort;
import vn.hsr.ticket.identity.staffbroker.domain.SsoState;
import vn.hsr.ticket.identity.staffbroker.domain.SsoStorePort;
import vn.hsr.ticket.identity.staffbroker.domain.StaffIdentity;
import vn.hsr.ticket.identity.staffbroker.domain.StaffNames;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfileRepository;
import vn.hsr.ticket.identity.token.api.TokenApi;
import vn.hsr.ticket.identity.token.api.TokenPair;

/**
 * SSO nhân viên qua authentik (CLAUDE.md mục 6 khối ticket-staff, mục 7.4): MFA do authentik thực thi, ở đây chỉ
 * kiểm {@code amr}. Theo policy của realm nhân viên: {@code sso.requireAmr} (mặc định {@code [mfa]}),
 * {@code session.absoluteTtl} (mặc định 8 giờ, BR-101), {@code sso.jitProvision} (tắt thì chỉ nhân viên admin đã tạo
 * trước mới đăng nhập được).
 */
public class StaffBrokerService implements StaffBrokerApi {

    static final String PROVIDER = "AUTHENTIK";
    static final String ACR_MFA = "2";
    /** Dự phòng khi policy không khai {@code session.absoluteTtl} (BR-101). */
    static final Duration STAFF_SESSION = Duration.ofHours(8);
    static final Duration STATE_TTL = Duration.ofMinutes(10);
    static final Duration CODE_TTL = Duration.ofSeconds(60);
    /** Lệch đồng hồ cho phép giữa identity-service và IdP khi so {@code auth_time}. */
    static final Duration STEP_UP_CLOCK_SKEW = Duration.ofSeconds(60);
    static final Set<String> CHANNELS = Set.of("BO", "POS");

    private final String staffTenant;
    private final String redirectUri;
    private final FederationApi federation;
    private final AccountApi accounts;
    private final RbacApi rbac;
    private final SessionApi sessions;
    private final TokenApi tokens;
    private final TenantApi tenants;
    private final PolicyApi policies;
    private final OidcClientPort oidc;
    private final SsoStorePort store;
    private final StaffProfileRepository profiles;
    private final GroupRoleMappingRepository groupMappings;
    private final PiiCipherPort cipher;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public StaffBrokerService(String staffTenant, String redirectUri, FederationApi federation, AccountApi accounts,
                              RbacApi rbac, SessionApi sessions, TokenApi tokens, TenantApi tenants,
                              PolicyApi policies, OidcClientPort oidc, SsoStorePort store, StaffProfileRepository profiles,
                              GroupRoleMappingRepository groupMappings, PiiCipherPort cipher, OutboxPort outbox,
                              UnitOfWorkPort unitOfWork, Clock clock) {
        this.staffTenant = staffTenant;
        this.redirectUri = redirectUri;
        this.federation = federation;
        this.accounts = accounts;
        this.rbac = rbac;
        this.sessions = sessions;
        this.tokens = tokens;
        this.tenants = tenants;
        this.policies = policies;
        this.oidc = oidc;
        this.store = store;
        this.profiles = profiles;
        this.groupMappings = groupMappings;
        this.cipher = cipher;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public String beginLogin(String channel) {
        String ch = channel == null ? "BO" : channel;
        if (!CHANNELS.contains(ch)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        IdpConfigView idp = idp();
        String state = randomToken();
        String nonce = randomToken();
        String verifier = randomToken();
        store.putState(state, new SsoState(nonce, verifier, ch), STATE_TTL);
        return oidc.authorizationUrl(idp, redirectUri, state, nonce, challengeOf(verifier), false);
    }

    @Override
    public String beginStepUp(UUID sessionId, UUID userId) {
        SessionView session = sessions.findActive(sessionId)
                .orElseThrow(() -> new DomainException(IdentityError.SESSION_REVOKED));
        TenantView tenant = tenants.requireByCode(staffTenant);
        if (!session.userId().equals(userId) || session.tenantId() != tenant.id()) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        IdpConfigView idp = idp();
        String state = randomToken();
        String nonce = randomToken();
        String verifier = randomToken();
        store.putState(state, new SsoState(nonce, verifier, session.channel(), sessionId, userId, clock.instant()),
                STATE_TTL);
        return oidc.authorizationUrl(idp, redirectUri, state, nonce, challengeOf(verifier), true);
    }

    @Override
    public String completeLogin(String code, String state) {
        if (code == null || code.isBlank() || state == null || state.isBlank()) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        SsoState pending = store.takeState(state).orElseThrow(() -> new DomainException(IdentityError.UNAUTHENTICATED));
        IdpConfigView idp = idp();
        StaffIdentity identity = oidc.exchange(idp, redirectUri, code, pending.codeVerifier(), pending.nonce());
        TenantPolicy policy = policies.forTenantCode(staffTenant);
        if (identity.amr() == null || !identity.amr().containsAll(policy.sso().requireAmr())) {
            throw new DomainException(IdentityError.FORBIDDEN, "Tài khoản chưa xác thực nhiều lớp (MFA) ở IdP");
        }
        TenantView tenant = tenants.requireByCode(staffTenant);
        if (pending.stepUp()) {
            return completeStepUp(pending, identity, tenant);
        }
        UUID sessionId = unitOfWork.execute(() -> {
            UUID userId = federation.findUser(staffTenant, PROVIDER, identity.issuer(), identity.subject())
                    .orElseGet(() -> linkOrProvision(identity, policy.sso().jitProvision()));
            AccountView account = accounts.findById(userId).orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            if (!account.active()) {
                throw new DomainException(IdentityError.ACCOUNT_LOCKED);
            }
            syncProfile(userId, identity);
            grantGroupRoles(tenant, userId, identity);
            // Đăng nhập này đã qua MFA ở IdP (kiểm amr ở trên): vai trò nhạy cảm đang chờ MFA có hiệu lực từ đây.
            rbac.activatePendingMfa(userId);
            SessionView session = sessions.open(new OpenSessionCommand(userId, tenant.id(), pending.channel(), null,
                    List.of("fed", "mfa"), 2,
                    Objects.requireNonNullElse(policy.session().absoluteTtl(), STAFF_SESSION)));
            accounts.recordLogin(userId);
            federation.recordLogin(staffTenant, PROVIDER, identity.issuer(), identity.subject());
            outbox.append(OutboxPort.OutboxMessage.of("AuthSession", session.id().toString(), Topics.LOGIN_SUCCEEDED,
                    "LoginSucceeded", new LoginSucceededPayload(userId, session.id(), tenant.code(),
                            pending.channel(), "sso", null, clock.instant())));
            return session.id();
        });
        String ssoCode = randomToken();
        store.putCode(ssoCode, sessionId, CODE_TTL);
        return ssoCode;
    }

    /**
     * IdP phải xác thực sau lúc bắt đầu step-up ({@code auth_time}; IdP bỏ qua {@code prompt=login} thì từ chối) và
     * đúng người của phiên. Không đồng bộ hồ sơ hay vai trò, không mở phiên: chỉ đẩy {@code auth_time} của phiên lên.
     */
    private String completeStepUp(SsoState pending, StaffIdentity identity, TenantView tenant) {
        if (identity.authTime() == null
                || identity.authTime().isBefore(pending.startedAt().minus(STEP_UP_CLOCK_SKEW))) {
            throw new DomainException(IdentityError.FORBIDDEN, "IdP không xác thực lại, hãy thử lại");
        }
        UUID userId = federation.findUser(staffTenant, PROVIDER, identity.issuer(), identity.subject())
                .orElseThrow(() -> new DomainException(IdentityError.FORBIDDEN));
        if (!userId.equals(pending.stepUpUserId())) {
            throw new DomainException(IdentityError.FORBIDDEN, "Tài khoản xác thực lại khác tài khoản đang đăng nhập");
        }
        UUID sessionId = pending.stepUpSessionId();
        unitOfWork.run(() -> {
            if (!sessions.reauthenticate(sessionId)) {
                throw new DomainException(IdentityError.SESSION_REVOKED);
            }
            outbox.append(OutboxPort.OutboxMessage.of("AuthSession", sessionId.toString(), Topics.LOGIN_SUCCEEDED,
                    "LoginSucceeded", new LoginSucceededPayload(userId, sessionId, tenant.code(), pending.channel(),
                            "sso-step-up", null, clock.instant())));
        });
        String ssoCode = randomToken();
        store.putCode(ssoCode, sessionId, CODE_TTL);
        return ssoCode;
    }

    @Override
    public TokenPair exchange(String ssoCode) {
        if (ssoCode == null || ssoCode.isBlank()) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        UUID sessionId = store.takeCode(ssoCode).orElseThrow(() -> new DomainException(IdentityError.UNAUTHENTICATED));
        SessionView session = sessions.findActive(sessionId)
                .orElseThrow(() -> new DomainException(IdentityError.SESSION_REVOKED));
        return tokens.issue(session, ACR_MFA);
    }

    @Override
    public void backchannelLogout(String logoutToken) {
        LogoutSubject subject = oidc.verifyLogoutToken(idp(), logoutToken);
        federation.findUser(staffTenant, PROVIDER, subject.issuer(), subject.subject())
                .ifPresent(userId -> sessions.revokeAll(userId, "LOGOUT_ALL"));
    }

    /**
     * Lần SSO đầu của danh tính IdP này: mã nhân viên khớp tài khoản admin tạo trước thì gắn vào tài khoản đó và kích
     * hoạt (giữ vai trò đã gán trước); mã đã thuộc tài khoản gắn với danh tính SSO khác thì từ chối (để admin xử lý,
     * không tự gộp tài khoản); không có thì tạo mới (JIT), hoặc từ chối nếu policy tắt {@code sso.jitProvision}.
     */
    private UUID linkOrProvision(StaffIdentity identity, boolean jitProvision) {
        String code = StaffNames.employeeCode(identity.employeeCode());
        if (code != null) {
            var existing = profiles.findUserIdByEmployeeCode(code);
            if (existing.isPresent()) {
                UUID userId = existing.get();
                if (federation.isLinked(userId, PROVIDER)) {
                    throw new DomainException(IdentityError.FORBIDDEN,
                            "Mã nhân viên đã gắn với tài khoản SSO khác, liên hệ quản trị");
                }
                federation.link(staffTenant, userId, PROVIDER, identity.issuer(), identity.subject());
                accounts.activateProvisioned(userId);
                return userId;
            }
        }
        if (!jitProvision) {
            throw new DomainException(IdentityError.FORBIDDEN, "Tài khoản nhân viên chưa được tạo, liên hệ quản trị");
        }
        return provision(identity);
    }

    private UUID provision(StaffIdentity identity) {
        AccountView account = accounts.createFederatedAccount(staffTenant);
        federation.link(staffTenant, account.id(), PROVIDER, identity.issuer(), identity.subject());
        return account.id();
    }

    private void syncProfile(UUID userId, StaffIdentity identity) {
        String name = identity.displayName() == null || identity.displayName().isBlank()
                ? identity.subject() : identity.displayName();
        PiiCipherPort.EncryptedValue enc = cipher.encrypt(name);
        profiles.upsert(new StaffProfile(userId, StaffNames.employeeCode(identity.employeeCode()), enc.ciphertext(),
                StaffNames.searchForm(name), enc.keyVersion(), identity.department()));
    }

    /**
     * Đồng bộ vai trò theo group mỗi lần SSO: cấp vai trò còn thiếu, thu hồi vai trò group đã cấp mà nhân viên không
     * còn ở group đó. IdP không trả group nào thì thu hồi hết vai trò group (an toàn về phía ít quyền hơn). Chỉ phát
     * {@code identity.role.assigned/revoked.v1} khi có thay đổi.
     */
    private void grantGroupRoles(TenantView tenant, UUID userId, StaffIdentity identity) {
        Set<String> wanted = identity.groups() == null || identity.groups().isEmpty()
                ? Set.of() : groupMappings.autoGrantRoleCodes(tenant.id(), identity.groups());
        rbac.syncGroupRoles(staffTenant, userId, wanted);
    }

    private IdpConfigView idp() {
        return federation.idpConfig(staffTenant, PROVIDER)
                .orElseThrow(() -> new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE, "Chưa cấu hình SSO"));
    }

    private String randomToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String challengeOf(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
