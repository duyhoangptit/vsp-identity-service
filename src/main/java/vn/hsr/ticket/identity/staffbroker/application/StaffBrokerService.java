package vn.hsr.ticket.identity.staffbroker.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.auth.api.LoginSucceededPayload;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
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
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfileRepository;
import vn.hsr.ticket.identity.token.api.TokenApi;
import vn.hsr.ticket.identity.token.api.TokenPair;

/**
 * SSO nhân viên qua authentik (CLAUDE.md mục 6 khối ticket-staff, mục 7.4): MFA do authentik thực thi, ở đây chỉ
 * kiểm {@code amr}. Phiên tuyệt đối 8 giờ (BR-101).
 * TODO(policy-engine): {@code requireAmr}, {@code absoluteTtl}, {@code jitProvision} đọc từ tenant_policy YAML.
 */
public class StaffBrokerService implements StaffBrokerApi {

    static final String PROVIDER = "AUTHENTIK";
    static final String ACR_MFA = "2";
    static final String REQUIRED_AMR = "mfa";
    static final Duration STAFF_SESSION = Duration.ofHours(8);
    static final Duration STATE_TTL = Duration.ofMinutes(10);
    static final Duration CODE_TTL = Duration.ofSeconds(60);
    static final Set<String> CHANNELS = Set.of("BO", "POS");

    private final String staffTenant;
    private final String redirectUri;
    private final FederationApi federation;
    private final AccountApi accounts;
    private final RbacApi rbac;
    private final SessionApi sessions;
    private final TokenApi tokens;
    private final TenantApi tenants;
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
                              OidcClientPort oidc, SsoStorePort store, StaffProfileRepository profiles,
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
        return oidc.authorizationUrl(idp, redirectUri, state, nonce, challengeOf(verifier));
    }

    @Override
    public String completeLogin(String code, String state) {
        if (code == null || code.isBlank() || state == null || state.isBlank()) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        SsoState pending = store.takeState(state).orElseThrow(() -> new DomainException(IdentityError.UNAUTHENTICATED));
        IdpConfigView idp = idp();
        StaffIdentity identity = oidc.exchange(idp, redirectUri, code, pending.codeVerifier(), pending.nonce());
        if (identity.amr() == null || !identity.amr().contains(REQUIRED_AMR)) {
            throw new DomainException(IdentityError.FORBIDDEN, "Tài khoản chưa xác thực nhiều lớp (MFA) ở IdP");
        }
        TenantView tenant = tenants.requireByCode(staffTenant);
        UUID sessionId = unitOfWork.execute(() -> {
            UUID userId = federation.findUser(staffTenant, PROVIDER, identity.issuer(), identity.subject())
                    .orElseGet(() -> provision(identity));
            AccountView account = accounts.findById(userId).orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            if (!account.active()) {
                throw new DomainException(IdentityError.ACCOUNT_LOCKED);
            }
            syncProfile(userId, identity);
            grantGroupRoles(tenant, userId, identity);
            SessionView session = sessions.open(new OpenSessionCommand(userId, tenant.id(), pending.channel(), null,
                    List.of("fed", "mfa"), 2, STAFF_SESSION));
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

    private UUID provision(StaffIdentity identity) {
        AccountView account = accounts.createFederatedAccount(staffTenant);
        federation.link(staffTenant, account.id(), PROVIDER, identity.issuer(), identity.subject());
        return account.id();
    }

    private void syncProfile(UUID userId, StaffIdentity identity) {
        String name = identity.displayName() == null || identity.displayName().isBlank()
                ? identity.subject() : identity.displayName();
        PiiCipherPort.EncryptedValue enc = cipher.encrypt(name);
        profiles.upsert(new StaffProfile(userId, identity.employeeCode(), enc.ciphertext(), searchForm(name),
                enc.keyVersion(), identity.department()));
    }

    /** Chỉ cấp vai trò chưa có, để không phát lại {@code identity.role.assigned.v1} mỗi lần đăng nhập. */
    private void grantGroupRoles(TenantView tenant, UUID userId, StaffIdentity identity) {
        if (identity.groups() == null || identity.groups().isEmpty()) {
            return;
        }
        Set<String> wanted = groupMappings.autoGrantRoleCodes(tenant.id(), identity.groups());
        Set<String> have = rbac.activeRoleCodes(userId);
        for (String roleCode : wanted) {
            if (!have.contains(roleCode)) {
                rbac.assign(new AssignRoleCommand(staffTenant, userId, roleCode, Map.of(), userId));
            }
        }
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

    /** Chữ thường, bỏ dấu, để tìm kiếm ở màn quản trị. */
    static String searchForm(String name) {
        String folded = Normalizer.normalize(name, Normalizer.Form.NFD).replaceAll("\\p{M}", "")
                .replace('đ', 'd').replace('Đ', 'D').toLowerCase(Locale.ROOT).trim();
        return folded.length() > 150 ? folded.substring(0, 150) : folded;
    }
}
