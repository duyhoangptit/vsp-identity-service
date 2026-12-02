package com.vsp.identity.account.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.account.api.EmailAddress;
import com.vsp.identity.account.api.ContactType;
import com.vsp.identity.account.api.ContactChangedPayload;
import com.vsp.identity.account.api.AccountView;
import com.vsp.identity.account.api.ConsentAcceptance;
import com.vsp.identity.account.api.ContactsAccessedPayload;
import com.vsp.identity.account.api.ContactsView;
import com.vsp.identity.account.api.RegisterCustomerCommand;
import com.vsp.identity.account.api.UserDisabledPayload;
import com.vsp.identity.account.api.UserEnabledPayload;
import com.vsp.identity.account.api.UserRegisteredPayload;
import com.vsp.identity.account.domain.ConsentCatalogPort;
import com.vsp.identity.account.domain.AccountStatus;
import com.vsp.identity.account.domain.ConsentPurpose;
import com.vsp.identity.account.domain.IdentifierType;
import com.vsp.identity.account.api.PhoneNumber;
import com.vsp.identity.account.domain.UserAccount;
import com.vsp.identity.account.domain.UserAccountRepository;
import com.vsp.identity.account.domain.UserIdentifier;
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.session.api.SessionApi;
import com.vsp.identity.policy.api.TenantView;
import com.vsp.identity.shared.kernel.BatchResult;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.shared.kernel.Ulid;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.shared.port.PiiCipherPort;
import com.vsp.identity.shared.port.UnitOfWorkPort;

/** Use case của module account: đăng ký khách, tra cứu theo định danh, ghi nhận đăng nhập. */
public class AccountService implements AccountApi {

    static final String PHONE_CONTEXT = "identifier:phone";
    static final String EMAIL_CONTEXT = "identifier:email";
    static final int MAX_CONSENTS = 20;
    /** {@code user_account.disabled_reason} khi job vô hiệu tài khoản không hoạt động. */
    public static final String INACTIVE_REASON = "INACTIVE";
    private static final Pattern CONSENT_CODE = Pattern.compile("[A-Z][A-Z0-9_]{0,63}");

    private final UserAccountRepository repository;
    private final TenantApi tenants;
    private final PiiCipherPort cipher;
    private final ConsentCatalogPort consentCatalog;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final SessionApi sessions;
    private final Clock clock;
    private final boolean consentCatalogCheck;

    /**
     * @param consentCatalogCheck {@code false}: bỏ qua đối chiếu với danh mục customer-service (mã lạ, phiên bản, mục bắt
     *                            buộc), chỉ kiểm định dạng. TODO(consent-catalog): bật lại khi customer-service cài
     *                            {@code GET /internal/v1/consent-purposes} và API danh mục công khai cho client.
     */
    public AccountService(UserAccountRepository repository, TenantApi tenants, PiiCipherPort cipher,
                          ConsentCatalogPort consentCatalog, OutboxPort outbox, UnitOfWorkPort unitOfWork,
                          SessionApi sessions, Clock clock, boolean consentCatalogCheck) {
        this.repository = repository;
        this.tenants = tenants;
        this.cipher = cipher;
        this.consentCatalog = consentCatalog;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.sessions = sessions;
        this.clock = clock;
        this.consentCatalogCheck = consentCatalogCheck;
    }

    @Override
    public List<ConsentAcceptance> validateConsents(List<ConsentAcceptance> submitted) {
        List<ConsentAcceptance> items = submitted == null ? List.of() : submitted;
        if (items.size() > MAX_CONSENTS) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        Set<String> seen = new HashSet<>();
        for (ConsentAcceptance item : items) {
            if (item == null || item.purposeCode() == null || !CONSENT_CODE.matcher(item.purposeCode()).matches()
                    || !seen.add(item.purposeCode())) {
                throw new DomainException(IdentityError.VALIDATION_FAILED);
            }
        }
        Instant now = clock.instant();
        if (!consentCatalogCheck) {
            return items.stream().map(i -> new ConsentAcceptance(i.purposeCode(), i.policyVersion(), now)).toList();
        }
        Map<String, ConsentPurpose> catalog = new HashMap<>();
        consentCatalog.activePurposes().forEach(p -> catalog.put(p.code(), p));
        for (ConsentAcceptance item : items) {
            ConsentPurpose purpose = catalog.get(item.purposeCode());
            if (purpose == null) {
                throw new DomainException(IdentityError.VALIDATION_FAILED);
            }
            if (!purpose.policyVersion().equals(item.policyVersion())) {
                throw new DomainException(IdentityError.CONSENT_REQUIRED);
            }
        }
        if (catalog.values().stream().anyMatch(p -> p.required() && !seen.contains(p.code()))) {
            throw new DomainException(IdentityError.CONSENT_REQUIRED);
        }
        return items.stream().map(i -> new ConsentAcceptance(i.purposeCode(), i.policyVersion(), now)).toList();
    }

    @Override
    public AccountView registerCustomer(RegisterCustomerCommand command) {
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        PhoneNumber phone = PhoneNumber.parse(command.phone());
        byte[] hash = cipher.blindIndex(PHONE_CONTEXT, phone.e164());

        return unitOfWork.execute(() -> {
            if (repository.findByIdentifier(tenant.id(), IdentifierType.PHONE, hash).isPresent()) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS);
            }
            var now = clock.instant();
            PiiCipherPort.EncryptedValue encrypted = cipher.encrypt(phone.e164());
            UserIdentifier identifier = UserIdentifier.verified(Ulid.next(clock), IdentifierType.PHONE, hash,
                    encrypted.ciphertext(), encrypted.keyVersion(), true, now);
            UserAccount account = UserAccount.registerWithVerifiedPhone(Ulid.next(clock), tenant.id(), identifier, now);
            UserAccount saved = repository.save(account);

            List<ConsentAcceptance> consents = validateConsents(command.consents());
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", saved.id().toString(), Topics.USER_REGISTERED,
                    "UserRegistered", new UserRegisteredPayload(saved.id(), tenant.code(), command.channel(),
                            command.deviceRef(), command.requestId(), IdentifierType.PHONE.name(), now, consents)));
            return toView(saved);
        });
    }

    @Override
    public Optional<AccountView> findByPhone(String tenantCode, String phone) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        byte[] hash = cipher.blindIndex(PHONE_CONTEXT, PhoneNumber.parse(phone).e164());
        return repository.findByIdentifier(tenant.id(), IdentifierType.PHONE, hash).map(AccountService::toView);
    }

    @Override
    public Optional<AccountView> findById(UUID userId) {
        return repository.findById(userId).map(AccountService::toView);
    }

    @Override
    public java.util.Set<UUID> idsByStatus(String tenantCode, String status) {
        return repository.findIdsByStatus(tenants.requireByCode(tenantCode).id(), status);
    }

    @Override
    public Optional<com.vsp.identity.account.api.AccountDetailView> detail(UUID userId) {
        return repository.findById(userId).map(a -> new com.vsp.identity.account.api.AccountDetailView(a.id(),
                a.tenantId(), a.status().name(), a.disabledReason(), a.disabledNote(), a.lastLoginAt(), a.createdAt()));
    }

    @Override
    public String identifierKey(String tenantCode, String phone) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        byte[] hash = cipher.blindIndex(PHONE_CONTEXT, PhoneNumber.parse(phone).e164());
        return tenant.id() + ":" + HexFormat.of().formatHex(hash);
    }

    @Override
    public AccountView createFederatedAccount(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return toView(repository.save(UserAccount.registerFederated(Ulid.next(clock), tenant.id(), clock.instant())));
    }

    @Override
    public AccountView createProvisionedAccount(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return toView(repository.save(UserAccount.provisionStaff(Ulid.next(clock), tenant.id(), clock.instant())));
    }

    @Override
    public void activateProvisioned(UUID userId) {
        UserAccount account = repository.findById(userId)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        if (account.activateProvisioned()) {
            repository.save(account);
        }
    }

    @Override
    public String identifierKeyOf(UUID userId) {
        UserAccount account = repository.findById(userId)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        UserIdentifier phone = account.identifiers().stream()
                .filter(i -> i.type() == IdentifierType.PHONE && i.valueHash() != null)
                .min((a, b) -> Boolean.compare(b.isPrimary(), a.isPrimary()))
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        return account.tenantId() + ":" + HexFormat.of().formatHex(phone.valueHash());
    }

    @Override
    public void recordLogin(UUID userId) {
        unitOfWork.run(() -> repository.findById(userId).ifPresent(account -> {
            if (account.recordLogin(clock.instant())) {
                repository.save(account);
            }
        }));
    }

    @Override
    public void disable(UUID userId, String reason, String note, UUID disabledBy) {
        if (userId.equals(disabledBy)) {
            throw new DomainException(IdentityError.FORBIDDEN, "Không thể tự vô hiệu hoá chính mình");
        }
        unitOfWork.run(() -> disable(repository.findById(userId)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND)), reason, note, disabledBy));
    }

    @Override
    public BatchResult disableInactive(String tenantCode, Duration inactiveFor, int limit) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Instant cutoff = clock.instant().minus(inactiveFor);
        int disabled = 0;
        int failed = 0;
        for (UUID userId : repository.findInactiveIds(tenant.id(), cutoff, limit)) {
            try {
                // Đọc lại trong transaction: người dùng vừa đăng nhập hoặc pod khác vừa vô hiệu thì bỏ qua.
                boolean changed = unitOfWork.execute(() -> repository.findById(userId)
                        .filter(a -> a.status() == AccountStatus.ACTIVE && a.inactiveSince(cutoff))
                        .map(a -> {
                            disable(a, INACTIVE_REASON, null, null);
                            return true;
                        }).orElse(false));
                if (changed) {
                    disabled++;
                }
            } catch (RuntimeException e) {
                failed++;
            }
        }
        return new BatchResult(disabled, failed);
    }

    private void disable(UserAccount account, String reason, String note, UUID disabledBy) {
        account.disable(reason, note);
        repository.save(account);
        // Token đã cấp còn sống tới 15 phút: thu hồi phiên và đặt mốc uid để chặn ngay (mục 5.3).
        sessions.revokeAll(account.id(), "ACCOUNT_DISABLED");
        outbox.append(OutboxPort.OutboxMessage.of("UserAccount", account.id().toString(), Topics.USER_DISABLED,
                "UserDisabled", new UserDisabledPayload(account.id(), disabledBy, clock.instant())));
    }

    @Override
    public void enable(UUID userId, UUID enabledBy) {
        unitOfWork.run(() -> {
            UserAccount account = repository.findById(userId)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            if (!account.enable()) {
                return;
            }
            repository.save(account);
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", userId.toString(), Topics.USER_ENABLED,
                    "UserEnabled", new UserEnabledPayload(userId, enabledBy, clock.instant())));
        });
    }

    @Override
    public ContactsView contactsOf(UUID userId, String caller) {
        UserAccount account = repository.findById(userId).filter(a -> a.status() != AccountStatus.DELETED)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        String phone = decryptPrimary(account, IdentifierType.PHONE);
        String email = decryptPrimary(account, IdentifierType.EMAIL);
        unitOfWork.run(() -> outbox.append(OutboxPort.OutboxMessage.of("UserAccount", userId.toString(),
                Topics.CONTACTS_ACCESSED, "ContactsAccessed",
                new ContactsAccessedPayload(userId, caller, clock.instant()))));
        return new ContactsView(userId, phone, email);
    }

    @Override
    public String contactKey(UUID userId, ContactType type, String value) {
        UserAccount account = repository.findById(userId)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        return account.tenantId() + ":" + HexFormat.of().formatHex(contactHash(type, value));
    }

    @Override
    public void ensureContactChangeable(UUID userId, ContactType type, String value) {
        UserAccount account = changeableAccount(userId);
        byte[] hash = contactHash(type, value);
        IdentifierType identifierType = IdentifierType.valueOf(type.name());
        repository.findByIdentifier(account.tenantId(), identifierType, hash).ifPresent(owner -> {
            throw owner.id().equals(userId)
                    ? new DomainException(IdentityError.VALIDATION_FAILED, "Giá trị mới trùng giá trị hiện tại")
                    : new DomainException(IdentityError.IDENTIFIER_EXISTS);
        });
    }

    @Override
    public void changeContact(UUID userId, ContactType type, String value) {
        byte[] hash = contactHash(type, value);
        IdentifierType identifierType = IdentifierType.valueOf(type.name());
        unitOfWork.run(() -> {
            UserAccount account = changeableAccount(userId);
            repository.findByIdentifier(account.tenantId(), identifierType, hash)
                    .filter(owner -> !owner.id().equals(userId))
                    .ifPresent(owner -> {
                        throw new DomainException(IdentityError.IDENTIFIER_EXISTS);
                    });
            var now = clock.instant();
            PiiCipherPort.EncryptedValue encrypted = cipher.encrypt(value);
            if (!account.changeIdentifier(identifierType, Ulid.next(clock), hash, encrypted.ciphertext(),
                    encrypted.keyVersion(), now)) {
                return;
            }
            repository.save(account);
            outbox.append(OutboxPort.OutboxMessage.of("UserAccount", userId.toString(), Topics.CONTACT_CHANGED,
                    "ContactChanged", new ContactChangedPayload(userId, type.name(), now)));
        });
    }

    private UserAccount changeableAccount(UUID userId) {
        UserAccount account = repository.findById(userId).filter(a -> a.status() != AccountStatus.DELETED)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        if (!"CUSTOMER".equals(tenants.requireById(account.tenantId()).realmType())) {
            throw new DomainException(IdentityError.FORBIDDEN, "Định danh nhân viên do hệ thống SSO quản lý");
        }
        if (!account.canLogin()) {
            throw new DomainException(IdentityError.ACCOUNT_LOCKED);
        }
        return account;
    }

    private byte[] contactHash(ContactType type, String value) {
        return switch (type) {
            case PHONE -> cipher.blindIndex(PHONE_CONTEXT, PhoneNumber.parse(value).e164());
            case EMAIL -> cipher.blindIndex(EMAIL_CONTEXT, EmailAddress.parse(value).value());
        };
    }

    private String decryptPrimary(UserAccount account, IdentifierType type) {
        return account.identifiers().stream()
                .filter(i -> i.type() == type && i.valueEnc() != null && i.deletedAt() == null)
                .min((a, b) -> Boolean.compare(b.isPrimary(), a.isPrimary()))
                .map(i -> cipher.decrypt(i.valueEnc(), i.encKeyVersion()))
                .orElse(null);
    }

    private static AccountView toView(UserAccount account) {
        return new AccountView(account.id(), account.tenantId(), account.status().name());
    }
}
