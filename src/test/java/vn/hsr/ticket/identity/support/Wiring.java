package vn.hsr.ticket.identity.support;

import java.time.Duration;
import java.util.List;
import vn.hsr.ticket.identity.account.api.ConsentAcceptance;
import vn.hsr.ticket.identity.account.application.AccountErasureService;
import vn.hsr.ticket.identity.account.application.AccountService;
import vn.hsr.ticket.identity.auth.application.AuthService;
import vn.hsr.ticket.identity.auth.application.DeviceKeyAuthService;
import vn.hsr.ticket.identity.auth.application.IdentifierChangeService;
import vn.hsr.ticket.identity.credential.application.CredentialService;
import vn.hsr.ticket.identity.device.application.DeviceService;
import vn.hsr.ticket.identity.device.infrastructure.crypto.JcaDeviceKeyVerifier;
import vn.hsr.ticket.identity.mfa.application.OtpService;
import vn.hsr.ticket.identity.mfa.domain.OtpChannels;
import vn.hsr.ticket.identity.mfa.domain.OtpPolicy;
import vn.hsr.ticket.identity.policy.application.PolicyQueryService;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.rbac.application.AppAccessService;
import vn.hsr.ticket.identity.rbac.application.RbacService;
import vn.hsr.ticket.identity.session.application.SessionService;
import vn.hsr.ticket.identity.session.domain.SessionPolicy;
import vn.hsr.ticket.identity.token.application.TokenService;

/** Lắp toàn bộ module bằng bản giả, không cần Spring. */
public final class Wiring {

    /** Hai consent bắt buộc của {@link Fakes.StaticConsentCatalog}, đúng phiên bản hiện hành. */
    public static List<ConsentAcceptance> requiredConsents() {
        return List.of(new ConsentAcceptance("TERMS_OF_SERVICE", "v1", null),
                new ConsentAcceptance("PRIVACY_POLICY", "v1", null));
    }

    public final Fakes.StaticConsentCatalog consentCatalog = new Fakes.StaticConsentCatalog();
    public final Fakes.MemoryTicketStore tickets = new Fakes.MemoryTicketStore();
    public final Fakes.DirectUnitOfWork uow = new Fakes.DirectUnitOfWork();
    public final Fakes.MutableClock clock = new Fakes.MutableClock();
    public final Fakes.CapturingOutbox outbox = new Fakes.CapturingOutbox();
    public final Fakes.CapturingSender sender = new Fakes.CapturingSender();
    public final Fakes.MemoryDenylist denylist = new Fakes.MemoryDenylist();
    public final Fakes.FakeIssuer issuer = new Fakes.FakeIssuer();
    public final Fakes.MemorySessionRepository sessionRepository = new Fakes.MemorySessionRepository();
    public final Fakes.MemoryAccountRepository accountRepository = new Fakes.MemoryAccountRepository();
    public final Fakes.MemoryCredentialRepository credentialRepository = new Fakes.MemoryCredentialRepository();
    public final Fakes.FakeHasher hasher = new Fakes.FakeHasher();
    public final Fakes.MemoryThrottle throttle = new Fakes.MemoryThrottle();
    public final Fakes.MemoryMfaChallenges mfaChallenges = new Fakes.MemoryMfaChallenges();
    public final Fakes.MemoryDeviceTrust devices = new Fakes.MemoryDeviceTrust();
    public final Fakes.MemoryFederation federation = new Fakes.MemoryFederation();
    public final Fakes.StaticStaffClaims staffClaims = new Fakes.StaticStaffClaims();
    public final Fakes.MemoryDeviceRepository deviceRepository = new Fakes.MemoryDeviceRepository();
    public final Fakes.MemoryDeviceChallenges deviceChallenges = new Fakes.MemoryDeviceChallenges(clock);
    public final Fakes.MemoryTenantPolicyRepository policyRepository = new Fakes.MemoryTenantPolicyRepository();
    public final Fakes.MemoryRoleRepository roleRepository = new Fakes.MemoryRoleRepository();
    public final Fakes.MemoryRbacRepository rbacRepository = new Fakes.MemoryRbacRepository(roleRepository);
    public final Fakes.MemoryApplicationRepository applicationRepository = new Fakes.MemoryApplicationRepository();
    public final Fakes.MemoryPermissionRepository permissionRepository = new Fakes.MemoryPermissionRepository(roleRepository);
    /** Id vai trò đang có dòng map group SSO (cổng {@code GroupMappingPort} giả). */
    public final java.util.Set<Integer> mappedRoleIds = new java.util.HashSet<>();
    public final TenantQueryService tenants;
    public final PolicyQueryService policies;
    public final CredentialService credentials;
    public final AccountService accounts;
    public final AccountErasureService erasure;
    public final IdentifierChangeService identifierChange;
    public final OtpService otp;
    public final SessionService sessions;
    public final TokenService tokens;
    public final AuthService auth;
    public final DeviceService deviceService;
    public final DeviceKeyAuthService deviceKeyAuth;
    /** Vai trò lấy từ {@link #roleRepository} (trống, test tự thêm). */
    public final RbacService rbac;
    public final AppAccessService appAccess;
    public final vn.hsr.ticket.identity.rbac.application.RoleCatalogService roleCatalog;

    public Wiring() {
        this(true);
    }

    /** @param consentCatalogCheck {@code false}: như cấu hình tạm tắt đối chiếu consent với danh mục passenger */
    public Wiring(boolean consentCatalogCheck) {
        uow.register(accountRepository, sessionRepository, credentialRepository, outbox, federation, deviceRepository,
                policyRepository);
        var cipher = new Fakes.HmacCipher();
        var limiter = new Fakes.CountingRateLimiter();
        tenants = new TenantQueryService(new Fakes.MemoryTenantRepository(), clock, Duration.ofSeconds(60));
        policies = new PolicyQueryService(policyRepository, tenants, clock, Duration.ofSeconds(60));
        sessions = new SessionService(sessionRepository, denylist, outbox, uow, clock, TokenService.ACCESS_TTL,
                tenantId -> tenantId == 2 ? new SessionPolicy(3, Duration.ofMinutes(30)) : new SessionPolicy(5, null));
        accounts = new AccountService(accountRepository, tenants, cipher, consentCatalog, outbox, uow, sessions, clock,
                consentCatalogCheck);
        otp = new OtpService(new Fakes.MemoryOtpStore(), sender, cipher, limiter, OtpPolicy.defaults(),
                new OtpChannels(List.of("ZALO", "SMS"), List.of("EMAIL")), clock);
        tokens = new TokenService(issuer, staffClaims, new Fakes.MemoryRefreshStore(clock), sessions, tenants, outbox,
                uow, clock);
        credentials = new CredentialService(credentialRepository, hasher, throttle, uow, clock, 2);
        identifierChange = new IdentifierChangeService(accounts, otp, limiter, clock);
        auth = new AuthService(accounts, otp, credentials, sessions, tokens, tenants, policies, limiter, tickets, mfaChallenges, devices, outbox, uow, clock);
        deviceService = new DeviceService(deviceRepository, deviceChallenges, new JcaDeviceKeyVerifier(), sessions,
                outbox, uow, clock);
        erasure = new AccountErasureService(accountRepository, credentials, federation, sessions, deviceService, outbox,
                uow, clock);
        deviceKeyAuth = new DeviceKeyAuthService(deviceService, accounts, sessions, tokens, tenants, devices, limiter,
                outbox, uow, clock);
        rbac = new RbacService(roleRepository, rbacRepository, applicationRepository, permissionRepository, tenants,
                policies, sessions, accounts,
                outbox, uow, clock);
        appAccess = new AppAccessService(roleRepository, rbacRepository, applicationRepository, tenants);
        roleCatalog = new vn.hsr.ticket.identity.rbac.application.RoleCatalogService(roleRepository,
                new Fakes.MemoryRoleCatalog(roleRepository, rbacRepository), permissionRepository, rbacRepository,
                applicationRepository, tenants, mappedRoleIds::contains, outbox, uow, clock);
    }
}
