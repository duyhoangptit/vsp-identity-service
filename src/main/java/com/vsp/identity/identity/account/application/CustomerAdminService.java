package com.vsp.identity.account.application;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.account.api.CustomerAccessedPayload;
import com.vsp.identity.account.api.CustomerAdminApi;
import com.vsp.identity.account.api.PhoneNumber;
import com.vsp.identity.account.domain.AccountStatus;
import com.vsp.identity.account.domain.IdentifierType;
import com.vsp.identity.account.domain.UserAccount;
import com.vsp.identity.account.domain.UserAccountRepository;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.policy.api.TenantView;
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.kernel.Topics;
import com.vsp.identity.shared.port.OutboxPort;
import com.vsp.identity.shared.port.PiiCipherPort;
import com.vsp.identity.shared.port.UnitOfWorkPort;

/**
 * API nội bộ cho customer-service (spec customer-service mục 10.2). Chỉ tài khoản realm {@code CUSTOMER} chưa ẩn danh;
 * còn lại trả như không tồn tại. Vô hiệu/kích hoạt đi qua {@link AccountApi} để giữ nguyên thu hồi phiên và sự kiện.
 */
public class CustomerAdminService implements CustomerAdminApi {

    static final String KIND_LOOKUP = "LOOKUP";
    static final String KIND_DETAIL = "DETAIL";
    static final int MAX_REASON_LENGTH = 64;
    private static final String CUSTOMER_REALM = "CUSTOMER";

    private final UserAccountRepository repository;
    private final AccountApi accounts;
    private final TenantApi tenants;
    private final PiiCipherPort cipher;
    private final FederationApi federation;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final String customerTenant;

    /** @param customerTenant mã tenant realm khách ({@code identity.customer-tenant}, mặc định {@code ticket-customer}) */
    public CustomerAdminService(UserAccountRepository repository, AccountApi accounts, TenantApi tenants,
                                PiiCipherPort cipher, FederationApi federation, OutboxPort outbox,
                                UnitOfWorkPort unitOfWork, Clock clock, String customerTenant) {
        this.repository = repository;
        this.accounts = accounts;
        this.tenants = tenants;
        this.cipher = cipher;
        this.federation = federation;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.customerTenant = customerTenant;
    }

    @Override
    public Optional<CustomerStatus> lookupByPhone(String phone, String caller) {
        TenantView tenant = tenants.requireByCode(customerTenant);
        byte[] hash = cipher.blindIndex(AccountService.PHONE_CONTEXT, PhoneNumber.parse(phone).e164());
        Optional<UserAccount> found = repository.findByIdentifier(tenant.id(), IdentifierType.PHONE, hash)
                .filter(a -> a.status() != AccountStatus.DELETED);
        found.ifPresent(a -> audit(a.id(), caller, KIND_LOOKUP));
        return found.map(a -> new CustomerStatus(a.id(), a.status().name()));
    }

    @Override
    public List<CustomerStatus> statuses(List<UUID> userIds) {
        if (userIds == null || userIds.size() > MAX_STATUS_BATCH || userIds.stream().anyMatch(Objects::isNull)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED,
                    "Tối đa " + MAX_STATUS_BATCH + " userId, không có giá trị rỗng");
        }
        if (userIds.isEmpty()) {
            return List.of();
        }
        LinkedHashSet<UUID> ids = new LinkedHashSet<>(userIds);
        Map<UUID, AccountStatus> found = repository.findStatuses(tenants.requireByCode(customerTenant).id(), ids);
        List<CustomerStatus> result = new ArrayList<>();
        for (UUID id : ids) {
            AccountStatus status = found.get(id);
            if (status != null && status != AccountStatus.DELETED) {
                result.add(new CustomerStatus(id, status.name()));
            }
        }
        return result;
    }

    @Override
    public Optional<CustomerAccountDetail> detail(UUID userId, String caller) {
        Optional<UserAccount> found = findCustomer(userId);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        UserAccount a = found.get();
        String phone = decryptPrimary(a, IdentifierType.PHONE);
        String email = decryptPrimary(a, IdentifierType.EMAIL);
        List<String> providers = federation.providersOf(userId);
        audit(userId, caller, KIND_DETAIL);
        return Optional.of(new CustomerAccountDetail(a.id(), a.status().name(), a.disabledReason(), a.createdAt(),
                a.lastLoginAt(), maskPhone(phone), maskEmail(email), providers));
    }

    @Override
    public void disable(UUID userId, String reasonCode, UUID actorUserId) {
        if (reasonCode == null || reasonCode.isBlank() || reasonCode.length() > MAX_REASON_LENGTH
                || actorUserId == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        UserAccount account = findCustomer(userId).orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        if (account.status() == AccountStatus.DISABLED) {
            return;
        }
        accounts.disable(userId, reasonCode, actorUserId);
    }

    @Override
    public void enable(UUID userId, UUID actorUserId) {
        if (actorUserId == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED);
        }
        findCustomer(userId).orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        // TODO(identity.user.enabled.v1): truyền actorUserId khi AccountApi.enable nhận enabledBy (spec mục 10.3).
        accounts.enable(userId);
    }

    private Optional<UserAccount> findCustomer(UUID userId) {
        return repository.findById(userId)
                .filter(a -> a.status() != AccountStatus.DELETED)
                .filter(a -> CUSTOMER_REALM.equals(tenants.requireById(a.tenantId()).realmType()));
    }

    /** Ghi dấu vết trong transaction riêng trước khi trả dữ liệu; lỗi thì ném, không trả (fail-closed). */
    private void audit(UUID userId, String caller, String kind) {
        unitOfWork.run(() -> outbox.append(OutboxPort.OutboxMessage.of("UserAccount", userId.toString(),
                Topics.CUSTOMER_ACCESSED, "CustomerAccessed",
                new CustomerAccessedPayload(userId, caller, kind, clock.instant()))));
    }

    private String decryptPrimary(UserAccount account, IdentifierType type) {
        return account.identifiers().stream()
                .filter(i -> i.type() == type && i.valueEnc() != null && i.deletedAt() == null)
                .min((x, y) -> Boolean.compare(y.isPrimary(), x.isPrimary()))
                .map(i -> cipher.decrypt(i.valueEnc(), i.encKeyVersion()))
                .orElse(null);
    }

    /** {@code +84912345678} thành {@code +84******678}: giữ mã nước và 3 số cuối. */
    static String maskPhone(String e164) {
        if (e164 == null) {
            return null;
        }
        if (e164.length() <= 6) {
            return "*".repeat(e164.length());
        }
        return e164.substring(0, 3) + "*".repeat(e164.length() - 6) + e164.substring(e164.length() - 3);
    }

    /** {@code nguyen.van.a@example.com} thành {@code n***@example.com}. */
    static String maskEmail(String email) {
        if (email == null) {
            return null;
        }
        int at = email.indexOf('@');
        if (at <= 0) {
            return "***";
        }
        return email.charAt(0) + "***" + email.substring(at);
    }
}
