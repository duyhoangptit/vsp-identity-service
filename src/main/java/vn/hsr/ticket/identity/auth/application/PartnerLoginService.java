package vn.hsr.ticket.identity.auth.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.account.api.PhoneNumber;
import vn.hsr.ticket.identity.account.api.RegisterCustomerCommand;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.PartnerLoginApi;
import vn.hsr.ticket.identity.auth.domain.DeviceTrustPort;
import vn.hsr.ticket.identity.auth.domain.PartnerFlowStorePort;
import vn.hsr.ticket.identity.auth.domain.PartnerFlowStorePort.PartnerIdentity;
import vn.hsr.ticket.identity.auth.domain.PartnerFlowStorePort.PartnerState;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.federation.api.OidcClientApi;
import vn.hsr.ticket.identity.federation.api.OidcClientApi.OidcIdentity;
import vn.hsr.ticket.identity.policy.api.PolicyApi;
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
 * Webview đối tác qua OIDC (authorization code + PKCE). Khoá liên kết là {@code (PARTNER_OIDC, issuer, subject)};
 * lần đầu khớp tài khoản theo SĐT đối tác đã xác thực ({@code phone_number} + {@code phone_number_verified}, đổi tên
 * qua {@code attribute_mapping} với khoá {@code phone}, {@code phoneVerified}). Phiên luôn hạn chế: scope
 * theo {@code partnerChannels.<KÊNH>.scopes} của policy (mặc định {@code booking:self}), {@code amr=[fed]},
 * {@code acr=1}, kênh ({@code chn}) là mã đối tác.
 */
public class PartnerLoginService implements PartnerLoginApi {

    static final String PROVIDER = "PARTNER_OIDC";
    static final Duration STATE_TTL = Duration.ofMinutes(10);
    static final Duration TICKET_TTL = Duration.ofMinutes(10);

    private final OidcClientApi oidc;
    private final PartnerFlowStorePort store;
    private final FederationApi federation;
    private final AccountApi accounts;
    private final TenantApi tenants;
    private final PolicyApi policies;
    private final RateLimiterPort rateLimiter;
    private final UnitOfWorkPort unitOfWork;
    private final String redirectUri;
    private final LoginSessions loginSessions;
    private final SecureRandom random = new SecureRandom();

    public PartnerLoginService(OidcClientApi oidc, PartnerFlowStorePort store, FederationApi federation,
                               AccountApi accounts, SessionApi sessions, TokenApi tokens, TenantApi tenants,
                               PolicyApi policies, DeviceTrustPort devices, RateLimiterPort rateLimiter, OutboxPort outbox,
                               UnitOfWorkPort unitOfWork, Clock clock, String redirectUri) {
        this.oidc = oidc;
        this.store = store;
        this.federation = federation;
        this.accounts = accounts;
        this.tenants = tenants;
        this.policies = policies;
        this.rateLimiter = rateLimiter;
        this.unitOfWork = unitOfWork;
        this.redirectUri = redirectUri;
        this.loginSessions = new LoginSessions(sessions, tokens, devices, accounts, outbox, clock);
    }

    @Override
    public String beginLogin(String tenantCode, String channel) {
        String ch = channel(channel);
        IdpConfigView idp = idp(tenantCode, ch);
        String state = randomToken();
        String nonce = randomToken();
        String verifier = randomToken();
        store.putState(state, new PartnerState(nonce, verifier, ch), STATE_TTL);
        return oidc.authorizationUrl(idp, redirectUri, state, nonce, challengeOf(verifier), false);
    }

    @Override
    public AuthResult complete(CallbackCommand command) {
        limitByIp(command.ipAddress());
        String ch = channel(command.channel());
        if (command.code() == null || command.code().isBlank() || command.state() == null) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        PartnerState pending = store.takeState(command.state())
                .filter(s -> s.channel().equals(ch))
                .orElseThrow(() -> new DomainException(IdentityError.UNAUTHENTICATED));
        IdpConfigView idp = idp(command.tenantCode(), ch);
        OidcIdentity identity = oidc.exchange(idp, redirectUri, command.code(), pending.codeVerifier(),
                pending.nonce());
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        var linked = federation.findUser(tenant.code(), PROVIDER, identity.issuer(), identity.subject());
        if (linked.isPresent()) {
            AccountView account = active(accounts.findById(linked.get())
                    .orElseThrow(() -> new DomainException(IdentityError.UNAUTHENTICATED)));
            return unitOfWork.execute(() -> {
                federation.recordLogin(tenant.code(), PROVIDER, identity.issuer(), identity.subject());
                return start(account, tenant, ch, command);
            });
        }
        String phone = verifiedPhone(identity, idp);
        var existing = accounts.findByPhone(tenant.code(), phone);
        if (existing.isEmpty()) {
            String ticket = randomToken();
            store.putTicket(ticket, new PartnerIdentity(ch, identity.issuer(), identity.subject(), phone), TICKET_TTL);
            throw new DomainException(IdentityError.CONSENT_REQUIRED)
                    .with("partnerTicket", ticket)
                    .with("partnerTicketExpiresIn", TICKET_TTL.toSeconds());
        }
        AccountView account = active(existing.get());
        return unitOfWork.execute(() -> {
            federation.link(tenant.code(), account.id(), PROVIDER, identity.issuer(), identity.subject());
            return start(account, tenant, ch, command);
        });
    }

    @Override
    public AuthResult register(RegisterCommand command) {
        limitByIp(command.ipAddress());
        String ch = channel(command.channel());
        // Kiểm consent trước khi tiêu thụ vé: dữ liệu sai thì người dùng sửa và gửi lại.
        accounts.validateConsents(command.consents());
        PartnerIdentity identity = command.partnerTicket() == null ? null
                : store.takeTicket(command.partnerTicket()).filter(i -> i.channel().equals(ch)).orElse(null);
        if (identity == null) {
            throw new DomainException(IdentityError.REGISTRATION_TICKET_INVALID);
        }
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        return unitOfWork.execute(() -> {
            AccountView account = accounts.registerCustomer(new RegisterCustomerCommand(tenant.code(),
                    identity.phone(), ch, command.deviceRef(), command.requestId(), command.consents()));
            federation.link(tenant.code(), account.id(), PROVIDER, identity.issuer(), identity.subject());
            return loginSessions.start(account, tenant, ch, command.deviceRef(), command.requestId(), true,
                    List.of("fed"), 1, "1", false, scopeOf(tenant, ch));
        });
    }

    private AuthResult start(AccountView account, TenantView tenant, String channel, CallbackCommand command) {
        return loginSessions.start(account, tenant, channel, command.deviceRef(), command.requestId(), false,
                List.of("fed"), 1, "1", false, scopeOf(tenant, channel));
    }

    /** {@code partnerChannels.<KÊNH>.scopes} của policy; kênh không khai thì {@code booking:self}. Không bao giờ rỗng. */
    private String scopeOf(TenantView tenant, String channel) {
        return String.join(" ", policies.forTenant(tenant.id()).partnerScopesOf(channel));
    }

    /** Chỉ tin SĐT đối tác đánh dấu đã xác thực; thiếu thì từ chối thay vì đoán. */
    private static String verifiedPhone(OidcIdentity identity, IdpConfigView idp) {
        Map<String, String> m = idp.attributeMapping();
        Object phone = identity.claims().get(m.getOrDefault("phone", "phone_number"));
        Object verified = identity.claims().get(m.getOrDefault("phoneVerified", "phone_number_verified"));
        boolean isVerified = verified instanceof Boolean b ? b : verified != null && "true".equalsIgnoreCase(
                verified.toString());
        if (phone == null || !isVerified) {
            throw new DomainException(IdentityError.FORBIDDEN, "Đối tác không cung cấp số điện thoại đã xác thực");
        }
        return PhoneNumber.parse(phone.toString()).e164();
    }

    private static AccountView active(AccountView account) {
        if (!account.active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        return account;
    }

    private IdpConfigView idp(String tenantCode, String channel) {
        return federation.partnerIdpConfig(tenantCode, channel)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Kênh đối tác chưa được hỗ trợ"));
    }

    private static String channel(String raw) {
        String ch = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (!ch.matches("[A-Z][A-Z0-9_]{1,15}")) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        return ch;
    }

    private void limitByIp(String ip) {
        if (ip != null && !rateLimiter.tryAcquire("partner-ip:" + ip, 30, Duration.ofMinutes(5))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 300L);
        }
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
