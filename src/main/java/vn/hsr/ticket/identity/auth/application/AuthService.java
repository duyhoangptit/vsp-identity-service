package vn.hsr.ticket.identity.auth.application;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.account.api.AccountView;
import vn.hsr.ticket.identity.account.api.RegisterCustomerCommand;
import vn.hsr.ticket.identity.account.api.PhoneNumber;
import vn.hsr.ticket.identity.auth.api.AuthApi;
import vn.hsr.ticket.identity.auth.api.AuthResult;
import vn.hsr.ticket.identity.auth.api.ChangePasswordCommand;
import vn.hsr.ticket.identity.auth.api.LoginFailedPayload;
import vn.hsr.ticket.identity.auth.api.ForgotPasswordCommand;
import vn.hsr.ticket.identity.auth.api.LoginSucceededPayload;
import vn.hsr.ticket.identity.auth.api.MfaChallenge;
import vn.hsr.ticket.identity.auth.api.ResetPasswordCommand;
import vn.hsr.ticket.identity.auth.api.VerifyMfaCommand;
import vn.hsr.ticket.identity.auth.domain.DeviceTrustPort;
import vn.hsr.ticket.identity.auth.domain.MfaChallengeStorePort;
import vn.hsr.ticket.identity.auth.domain.PendingMfa;
import vn.hsr.ticket.identity.auth.api.PasswordLoginCommand;
import vn.hsr.ticket.identity.auth.api.OtpLoginCommand;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.auth.domain.RegistrationTicketPort;
import vn.hsr.ticket.identity.credential.api.CredentialApi;
import vn.hsr.ticket.identity.credential.api.CredentialChangedPayload;
import vn.hsr.ticket.identity.credential.api.PasswordHash;
import vn.hsr.ticket.identity.mfa.api.MfaApi;
import vn.hsr.ticket.identity.mfa.api.OtpIssued;
import vn.hsr.ticket.identity.mfa.api.OtpPurpose;
import vn.hsr.ticket.identity.mfa.api.OtpRecipient;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.RateLimiterPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.token.api.TokenApi;
import vn.hsr.ticket.identity.token.api.TokenPair;

/**
 * Điều phối đăng ký và đăng nhập khách bằng SĐT + OTP (BR-099). Đăng ký và đăng nhập là hai use case riêng.
 * Phiên khách sống 30 ngày, trượt theo refresh. acr "1" = một yếu tố (OTP), nâng lên khi có step-up (ví).
 */
public class AuthService implements AuthApi {

    static final String ACR_OTP = "1";
    static final Duration CUSTOMER_SESSION = Duration.ofDays(30);
    static final Duration REGISTRATION_TICKET_TTL = Duration.ofMinutes(10);
    static final Duration MFA_TTL = Duration.ofMinutes(5);
    static final Duration DEVICE_TRUST_TTL = Duration.ofDays(180);
    static final String ACR_TWO_FACTOR = "2";

    private final AccountApi accounts;
    private final MfaApi mfa;
    private final CredentialApi credentials;
    private final SessionApi sessions;
    private final TokenApi tokens;
    private final TenantApi tenants;
    private final RateLimiterPort rateLimiter;
    private final RegistrationTicketPort tickets;
    private final MfaChallengeStorePort mfaChallenges;
    private final DeviceTrustPort devices;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public AuthService(AccountApi accounts, MfaApi mfa, CredentialApi credentials, SessionApi sessions, TokenApi tokens, TenantApi tenants,
                       RateLimiterPort rateLimiter, RegistrationTicketPort tickets, MfaChallengeStorePort mfaChallenges,
                       DeviceTrustPort devices, OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.accounts = accounts;
        this.mfa = mfa;
        this.credentials = credentials;
        this.sessions = sessions;
        this.tokens = tokens;
        this.tenants = tenants;
        this.rateLimiter = rateLimiter;
        this.tickets = tickets;
        this.mfaChallenges = mfaChallenges;
        this.devices = devices;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public OtpIssued requestLoginOtp(RequestOtpCommand command) {
        String phone = PhoneNumber.parse(command.phone()).e164();
        if (command.ipAddress() != null
                && !rateLimiter.tryAcquire("otp-ip:" + command.ipAddress(), 20, Duration.ofHours(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 3600L);
        }
        String key = accounts.identifierKey(command.tenantCode(), phone);
        return mfa.requestOtp(key, OtpRecipient.phone(phone), OtpPurpose.LOGIN);
    }

    @Override
    public AuthResult register(RegisterCommand command) {
        boolean hasOtp = command.otp() != null && !command.otp().isBlank();
        boolean hasTicket = command.registrationTicket() != null && !command.registrationTicket().isBlank();
        if (hasOtp == hasTicket) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        String phone = PhoneNumber.parse(command.phone()).e164();
        String key = accounts.identifierKey(command.tenantCode(), phone);
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        // Kiểm consent trước khi tiêu thụ OTP/vé: lỗi dữ liệu hay passenger lỗi không làm mất bằng chứng SĐT.
        accounts.validateConsents(command.consents());
        // Băm trước transaction và trước khi tiêu thụ OTP: mật khẩu yếu không làm mất bằng chứng SĐT.
        PasswordHash password = command.password() == null ? null : credentials.hash(command.password());
        if (hasTicket) {
            if (!tickets.consume(command.registrationTicket(), key)) {
                throw new DomainException(IdentityError.REGISTRATION_TICKET_INVALID);
            }
        } else {
            mfa.verifyOtp(key, OtpPurpose.LOGIN, command.otp());
        }
        // Một transaction cho đăng ký, phiên, lần đăng nhập và sự kiện (xem CLAUDE.md A.6).
        return unitOfWork.execute(() -> {
            // AccountApi.registerCustomer tự ném IDENTIFIER_EXISTS, kể cả khi hai request đăng ký chạy song song.
            AccountView account = accounts.registerCustomer(new RegisterCustomerCommand(command.tenantCode(), phone,
                    command.channel(), command.deviceRef(), command.requestId(), command.consents()));
            if (password != null) {
                credentials.store(account.id(), password);
            }
            return startSession(account, tenant, command.channel(), command.deviceRef(), command.requestId(), true,
                    List.of("otp"), 1, ACR_OTP, true);
        });
    }

    @Override
    public AuthResult loginWithOtp(OtpLoginCommand command) {
        String phone = PhoneNumber.parse(command.phone()).e164();
        String key = accounts.identifierKey(command.tenantCode(), phone);
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        mfa.verifyOtp(key, OtpPurpose.LOGIN, command.otp());
        return unitOfWork.execute(() -> {
            AccountView account = accounts.findByPhone(command.tenantCode(), phone)
                    .orElseThrow(() -> registrationRequired(key));
            if (!account.active()) {
                throw new DomainException(IdentityError.ACCOUNT_LOCKED);
            }
            return startSession(account, tenant, command.channel(), command.deviceRef(), command.requestId(), false,
                    List.of("otp"), 1, ACR_OTP, true);
        });
    }

    @Override
    public AuthResult loginWithPassword(PasswordLoginCommand command) {
        String phone = PhoneNumber.parse(command.phone()).e164();
        String key = accounts.identifierKey(command.tenantCode(), phone);
        if (command.ipAddress() != null
                && !rateLimiter.tryAcquire("login-ip:" + command.ipAddress(), 30, Duration.ofMinutes(5))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 300L);
        }
        if (!rateLimiter.tryAcquire("login-id:" + key, 10, Duration.ofMinutes(15))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 900L);
        }
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        AccountView account = accounts.findByPhone(command.tenantCode(), phone).orElse(null);
        if (account == null) {
            credentials.burn(command.password());
            throw loginFailed(null, tenant, command, "UNKNOWN_IDENTIFIER");
        }
        if (!credentials.verify(account.id(), command.password())) {
            throw loginFailed(account.id(), tenant, command, "BAD_CREDENTIALS");
        }
        // Chỉ lộ trạng thái tài khoản sau khi mật khẩu đúng.
        if (!account.active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        // Thiết bị chưa được ghi nhớ (không có hoặc sai device trust token) phải qua yếu tố thứ hai
        // (policy mfa.triggers: NEW_DEVICE). Không tin deviceRef do client tự khai.
        if (!devices.isTrusted(account.id(), command.deviceTrustToken())) {
            return new AuthResult(account.id(), false, null, beginMfa(account, tenant, command, key, phone));
        }
        return unitOfWork.execute(() -> startSession(account, tenant, command.channel(), command.deviceRef(),
                command.requestId(), false, List.of("pwd"), 1, ACR_OTP, false));
    }

    private MfaChallenge beginMfa(AccountView account, TenantView tenant, PasswordLoginCommand command, String key,
                                  String phone) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        mfa.requestOtp(key, OtpRecipient.phone(phone), OtpPurpose.STEP_UP);
        mfaChallenges.put(token, new PendingMfa(account.id(), tenant.code(), command.channel(), command.deviceRef(),
                command.requestId(), key), MFA_TTL);
        return new MfaChallenge(token, List.of("SMS"), clock.instant().plus(MFA_TTL));
    }

    @Override
    public AuthResult verifyMfa(VerifyMfaCommand command) {
        if (command.ipAddress() != null
                && !rateLimiter.tryAcquire("mfa-ip:" + command.ipAddress(), 30, Duration.ofMinutes(5))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 300L);
        }
        PendingMfa pending = mfaChallenges.get(command.mfaToken())
                .orElseThrow(() -> new DomainException(IdentityError.OTP_INVALID));
        // OTP sai 3 lần thì khoá (BR-100); token chỉ hết hiệu lực khi đúng hoặc quá 5 phút.
        mfa.verifyOtp(pending.identifierKey(), OtpPurpose.STEP_UP, command.otp());
        mfaChallenges.delete(command.mfaToken());
        TenantView tenant = tenants.requireByCode(pending.tenantCode());
        AccountView account = accounts.findById(pending.userId())
                .orElseThrow(() -> new DomainException(IdentityError.INVALID_CREDENTIALS));
        if (!account.active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        return unitOfWork.execute(() -> startSession(account, tenant, pending.channel(), pending.deviceRef(),
                pending.requestId(), false, List.of("pwd", "otp"), 2, ACR_TWO_FACTOR, true));
    }

    @Override
    public OtpIssued requestPasswordReset(ForgotPasswordCommand command) {
        String phone = PhoneNumber.parse(command.phone()).e164();
        String key = accounts.identifierKey(command.tenantCode(), phone);
        if (command.ipAddress() != null
                && !rateLimiter.tryAcquire("forgot-ip:" + command.ipAddress(), 20, Duration.ofHours(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 3600L);
        }
        // Giới hạn áp như nhau cho SĐT có và không có tài khoản, để lỗi 429 không lộ SĐT nào đã đăng ký.
        if (!rateLimiter.tryAcquire("forgot-cd:" + key, 1, Duration.ofSeconds(60))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 60L);
        }
        if (!rateLimiter.tryAcquire("forgot-id:" + key, 5, Duration.ofHours(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 3600L);
        }
        if (accounts.findByPhone(command.tenantCode(), phone).filter(AccountView::active).isPresent()) {
            return mfa.requestOtp(key, OtpRecipient.phone(phone), OtpPurpose.RECOVERY);
        }
        return new OtpIssued(clock.instant().plus(Duration.ofMinutes(5)), 60);
    }

    @Override
    public void resetPassword(ResetPasswordCommand command) {
        String phone = PhoneNumber.parse(command.phone()).e164();
        String key = accounts.identifierKey(command.tenantCode(), phone);
        if (command.ipAddress() != null
                && !rateLimiter.tryAcquire("reset-ip:" + command.ipAddress(), 30, Duration.ofHours(1))) {
            throw new DomainException(IdentityError.RATE_LIMITED, null, 3600L);
        }
        // Băm trước khi tiêu thụ OTP: mật khẩu yếu không làm mất OTP.
        PasswordHash hash = credentials.hash(command.newPassword());
        mfa.verifyOtp(key, OtpPurpose.RECOVERY, command.otp());
        AccountView account = accounts.findByPhone(command.tenantCode(), phone)
                .orElseThrow(() -> new DomainException(IdentityError.OTP_INVALID));
        if (!account.active()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        unitOfWork.run(() -> {
            credentials.store(account.id(), hash);
            credentials.unlock(account.id());
            sessions.revokeAll(account.id(), "PASSWORD_CHANGED");
            // Quên mật khẩu có thể do bị chiếm tài khoản: thiết bị đã ghi nhớ phải qua MFA lại.
            devices.revokeAll(account.id());
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", account.id().toString(),
                    Topics.CREDENTIAL_CHANGED, "CredentialChanged",
                    new CredentialChangedPayload(account.id(), "PASSWORD_RESET", clock.instant())));
        });
    }

    private DomainException loginFailed(UUID userId, TenantView tenant, PasswordLoginCommand command, String reason) {
        unitOfWork.run(() -> outbox.append(OutboxPort.OutboxMessage.of("UserAccount",
                userId == null ? tenant.code() : userId.toString(), Topics.LOGIN_FAILED, "LoginFailed",
                new LoginFailedPayload(userId, tenant.code(), command.channel(), "pwd", reason, command.requestId(),
                        clock.instant()))));
        return new DomainException(IdentityError.INVALID_CREDENTIALS);
    }

    @Override
    public void changePassword(ChangePasswordCommand command) {
        if (credentials.hasPassword(command.userId())) {
            if (command.currentPassword() == null || !credentials.verify(command.userId(), command.currentPassword())) {
                throw new DomainException(IdentityError.INVALID_CREDENTIALS);
            }
        } else {
            if (command.otp() == null || command.otp().isBlank()) {
                throw new DomainException(IdentityError.OTP_INVALID);
            }
            mfa.verifyOtp(accounts.identifierKeyOf(command.userId()), OtpPurpose.LOGIN, command.otp());
        }
        PasswordHash hash = credentials.hash(command.newPassword());
        unitOfWork.run(() -> {
            credentials.store(command.userId(), hash);
            // Token cũ có thể do kẻ đánh cắp giữ: thu hồi mọi phiên, người dùng đăng nhập lại (mục 5.3).
            sessions.revokeAll(command.userId(), "PASSWORD_CHANGED");
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", command.userId().toString(),
                    Topics.CREDENTIAL_CHANGED, "CredentialChanged",
                    new CredentialChangedPayload(command.userId(), "PASSWORD", clock.instant())));
        });
    }

    /** OTP đã tiêu thụ nhưng SĐT chưa đăng ký: cấp vé để client đăng ký ngay, không phải xin OTP thứ hai. */
    private DomainException registrationRequired(String identifierKey) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String ticket = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        tickets.store(ticket, identifierKey, REGISTRATION_TICKET_TTL);
        return new DomainException(IdentityError.ACCOUNT_NOT_REGISTERED)
                .with("registrationTicket", ticket)
                .with("registrationTicketExpiresIn", REGISTRATION_TICKET_TTL.toSeconds());
    }

    /**
     * Mở phiên, cấp token, ghi lần đăng nhập và sự kiện. Gọi bên trong transaction của use case.
     *
     * @param trustDevice {@code true} khi lần đăng nhập này đã chứng minh giữ SĐT (OTP): cấp device trust token để
     *                    lần sau đăng nhập mật khẩu trên thiết bị này không phải MFA
     */
    private AuthResult startSession(AccountView account, TenantView tenant, String channel, String deviceRef,
                                    String requestId, boolean newUser, List<String> amr, int authLevel,
                                    String acr, boolean trustDevice) {
        // Token refresh ghi Redis trong transaction; DB rollback thì token mồ côi chỉ dẫn tới SESSION_REVOKED.
        SessionView session = sessions.open(new OpenSessionCommand(account.id(), tenant.id(), channel, deviceRef,
                amr, authLevel, CUSTOMER_SESSION));
        TokenPair pair = tokens.issue(session, acr);
        // Ghi Redis trong transaction; DB rollback thì token mồ côi không bao giờ tới tay client.
        String deviceTrustToken = trustDevice ? devices.issue(account.id(), DEVICE_TRUST_TTL) : null;
        accounts.recordLogin(account.id());
        outbox.append(OutboxPort.OutboxMessage.of("AuthSession", session.id().toString(), Topics.LOGIN_SUCCEEDED,
                "LoginSucceeded", new LoginSucceededPayload(account.id(), session.id(), tenant.code(), channel,
                        String.join("+", amr), requestId, clock.instant())));
        return new AuthResult(account.id(), newUser, pair, null, deviceTrustToken);
    }

    @Override
    public TokenPair refresh(String refreshToken) {
        return tokens.refresh(refreshToken);
    }

    @Override
    public void logout(UUID sessionId, String refreshToken) {
        tokens.revokeRefreshToken(refreshToken, sessionId);
        sessions.revoke(sessionId, "LOGOUT");
    }

    @Override
    public void logoutAll(UUID userId) {
        sessions.revokeAll(userId, "LOGOUT_ALL");
        devices.revokeAll(userId);
    }

    @Override
    public Instant now() {
        return clock.instant();
    }
}
