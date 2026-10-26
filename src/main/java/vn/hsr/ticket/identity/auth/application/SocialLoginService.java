package vn.hsr.ticket.identity.auth.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.account.api.PhoneNumber;
import vn.hsr.ticket.identity.account.api.RegisterCustomerCommand;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.SocialLoginApi;
import vn.hsr.ticket.identity.auth.domain.DeviceTrustPort;
import vn.hsr.ticket.identity.auth.domain.SocialFlowStorePort;
import vn.hsr.ticket.identity.auth.domain.SocialIdentity;
import vn.hsr.ticket.identity.auth.domain.SocialTokenVerifierPort;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.mfa.api.MfaApi;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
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
 * Đăng nhập Google/Apple (luồng app gửi id_token từ SDK). Quy tắc liên kết (CLAUDE.md 7.5): khoá là
 * {@code (provider, issuer, subject)}, không bao giờ tự gộp theo email; lần đầu phải chứng minh sở hữu SĐT bằng OTP;
 * mỗi tài khoản chỉ một liên kết cho mỗi provider. Đăng nhập chỉ bằng mạng xã hội là một yếu tố ({@code acr=1}) và
 * không cấp device trust token (chưa chứng minh SĐT); lần đầu kèm OTP là hai yếu tố.
 * TODO(social-web): luồng web chuyển hướng (authorize + callback, Apple cần client_secret dạng JWT).
 */
public class SocialLoginService implements SocialLoginApi {

    static final Set<String> PROVIDERS = Set.of("GOOGLE", "APPLE");
    static final Duration NONCE_TTL = Duration.ofMinutes(5);
    static final Duration TICKET_TTL = Duration.ofMinutes(10);
    static final String ACR_ONE_FACTOR = "1";
    static final String ACR_TWO_FACTOR = "2";

    private final SocialTokenVerifierPort verifier;
    private final SocialFlowStorePort store;
    private final AccountApi accounts;
    private final FederationApi federation;
    private final MfaApi mfa;
    private final TenantApi tenants;
    private final RateLimiterPort rateLimiter;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final LoginSessions loginSessions;
    private final SecureRandom random = new SecureRandom();

    public SocialLoginService(SocialTokenVerifierPort verifier, SocialFlowStorePort store, AccountApi accounts,
                              FederationApi federation, MfaApi mfa, SessionApi sessions, TokenApi tokens,
                              TenantApi tenants, DeviceTrustPort devices, RateLimiterPort rateLimiter,
                              OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.verifier = verifier;
        this.store = store;
        this.accounts = accounts;
        this.federation = federation;
        this.mfa = mfa;
        this.tenants = tenants;
        this.rateLimiter = rateLimiter;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.loginSessions = new LoginSessions(sessions, tokens, devices, accounts, outbox, clock);
    }

    @Override
    public SocialNonce issueNonce() {
        String nonce = randomToken();
        store.putNonce(nonce, NONCE_TTL);
        return new SocialNonce(nonce, clock.instant().plus(NONCE_TTL));
    }

    @Override
    public AuthResult exchange(ExchangeCommand command) {
        limitByIp(command.ipAddress());
        String provider = provider(command.provider());
        if (command.idToken() == null || command.idToken().isBlank() || command.nonce() == null
                || !store.takeNonce(command.nonce())) {
            throw new DomainException(IdentityError.CHALLENGE_EXPIRED);
        }
        SocialIdentity identity = verifier.verify(provider, command.idToken(), command.nonce());
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        var linked = federation.findUser(tenant.code(), provider, identity.issuer(), identity.subject());
        if (linked.isEmpty()) {
            String ticket = randomToken();
            store.putTicket(ticket, identity, TICKET_TTL);
            throw new DomainException(IdentityError.SOCIAL_LINK_REQUIRED)
                    .with("socialTicket", ticket)
                    .with("socialTicketExpiresIn", TICKET_TTL.toSeconds());
        }
        AccountView account = accounts.findById(linked.get())
                .orElseThrow(() -> new DomainException(IdentityError.INVALID_CREDENTIALS));
        if (!account.active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        return unitOfWork.execute(() -> {
            federation.recordLogin(tenant.code(), provider, identity.issuer(), identity.subject());
            return loginSessions.start(account, tenant, command.channel(), command.deviceRef(), command.requestId(),
                    false, List.of("fed"), 1, ACR_ONE_FACTOR, false);
        });
    }

    @Override
    public AuthResult complete(CompleteCommand command) {
        limitByIp(command.ipAddress());
        if (command.socialTicket() == null || store.peekTicket(command.socialTicket()).isEmpty()) {
            throw new DomainException(IdentityError.REGISTRATION_TICKET_INVALID);
        }
        String phone = PhoneNumber.parse(command.phone()).e164();
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        var existing = accounts.findByPhone(tenant.code(), phone);
        if (existing.isEmpty()) {
            // Kiểm consent trước khi tiêu thụ OTP: lỗi dữ liệu không làm mất bằng chứng SĐT.
            accounts.validateConsents(command.consents());
        } else if (!existing.get().active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        mfa.verifyOtp(accounts.identifierKey(tenant.code(), phone), OtpPurpose.LOGIN, command.otp());
        SocialIdentity identity = store.takeTicket(command.socialTicket())
                .orElseThrow(() -> new DomainException(IdentityError.REGISTRATION_TICKET_INVALID));
        return unitOfWork.execute(() -> {
            // Danh tính mạng xã hội có thể vừa được liên kết ở request khác kể từ lúc cấp vé.
            if (federation.findUser(tenant.code(), identity.provider(), identity.issuer(), identity.subject())
                    .isPresent()) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Tài khoản mạng xã hội đã được liên kết");
            }
            boolean newUser = existing.isEmpty();
            AccountView account = newUser
                    ? accounts.registerCustomer(new RegisterCustomerCommand(tenant.code(), phone, command.channel(),
                            command.deviceRef(), command.requestId(), command.consents()))
                    : existing.get();
            if (!newUser && federation.isLinked(account.id(), identity.provider())) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS,
                        "Tài khoản đã liên kết một tài khoản " + identity.provider() + " khác");
            }
            federation.link(tenant.code(), account.id(), identity.provider(), identity.issuer(), identity.subject());
            return loginSessions.start(account, tenant, command.channel(), command.deviceRef(), command.requestId(),
                    newUser, List.of("fed", "otp"), 2, ACR_TWO_FACTOR, true);
        });
    }

    private void limitByIp(String ip) {
        if (ip != null && !rateLimiter.tryAcquire("social-ip:" + ip, 30, Duration.ofMinutes(5))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 300L);
        }
    }

    private static String provider(String raw) {
        String provider = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (!PROVIDERS.contains(provider)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Nhà cung cấp đăng nhập không hỗ trợ");
        }
        return provider;
    }

    private String randomToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
