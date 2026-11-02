package vn.hsr.ticket.identity.token.application;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi;
import vn.hsr.ticket.identity.token.domain.KeyRotationTimings;
import vn.hsr.ticket.identity.token.domain.KeyVaultPort;
import vn.hsr.ticket.identity.token.domain.SigningKey;
import vn.hsr.ticket.identity.token.domain.SigningKeyRepository;

/**
 * Vòng đời khoá ký theo mục 5.4. Tạo phiên bản khoá ở Vault nằm ngoài transaction (không gọi HTTP trong transaction);
 * nếu hai pod cùng tạo, chỉ mục duy nhất PENDING giữ lại một, phiên bản Vault còn lại bỏ đi. Chuyển trạng thái chạy
 * trong transaction có khoá dòng nên nhiều pod chạy job song song vẫn đúng.
 */
public class SigningKeyService implements SigningKeyAdminApi {

    private final SigningKeyRepository repository;
    private final KeyVaultPort vault;
    private final TenantApi tenants;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;
    private final KeyRotationTimings timings;

    public SigningKeyService(SigningKeyRepository repository, KeyVaultPort vault, TenantApi tenants, OutboxPort outbox,
                             UnitOfWorkPort unitOfWork, Clock clock, KeyRotationTimings timings) {
        this.repository = repository;
        this.vault = vault;
        this.tenants = tenants;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
        this.timings = timings;
    }

    @Override
    public List<SigningKeyView> list(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return repository.findPublished(tenant.id()).stream()
                .sorted(Comparator.comparing(SigningKey::publishAt).reversed())
                .map(SigningKeyService::view).toList();
    }

    @Override
    public SigningKeyView rotate(String tenantCode, UUID requestedBy) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        if (find(repository.findPublished(tenant.id()), SigningKey.Status.PENDING).isPresent()) {
            throw new DomainException(IdentityError.VERSION_CONFLICT, "Đang có khoá chờ kích hoạt");
        }
        Instant now = clock.instant();
        return view(createPending(tenant, now.plus(timings.publishLead()), requestedBy));
    }

    @Override
    public List<AdvanceFailure> advanceAll() {
        List<AdvanceFailure> failed = new ArrayList<>();
        for (TenantView tenant : tenants.listActive()) {
            try {
                advance(tenant);
            } catch (RuntimeException e) {
                failed.add(new AdvanceFailure(tenant.code(), e));
            }
        }
        return failed;
    }

    void advance(TenantView tenant) {
        List<SigningKey> keys = repository.findPublished(tenant.id());
        Optional<SigningKey> active = find(keys, SigningKey.Status.ACTIVE);
        boolean pending = find(keys, SigningKey.Status.PENDING).isPresent();
        Instant now = clock.instant();
        try {
            if (!pending && active.isEmpty()) {
                // Realm chưa có khoá: chưa có token nào để bảo vệ, dùng ngay (gateway có thể từ chối tối đa một chu kỳ
                // cache).
                createPending(tenant, now, null);
            } else if (!pending && !now.isBefore(active.get().signFromAt().plus(timings.rotateEvery()))) {
                createPending(tenant, now.plus(timings.publishLead()), null);
            }
        } catch (DomainException e) {
            if (e.error() != IdentityError.VERSION_CONFLICT) {
                throw e;
            }
            // Pod khác vừa tạo khoá PENDING: vẫn chuyển trạng thái bên dưới.
        }
        unitOfWork.run(() -> transition(tenant));
    }

    private void transition(TenantView tenant) {
        List<SigningKey> keys = repository.lockPublished(tenant.id());
        Instant now = clock.instant();
        Optional<SigningKey> active = find(keys, SigningKey.Status.ACTIVE);
        Optional<SigningKey> pending = find(keys, SigningKey.Status.PENDING)
                // Chưa có khoá đang ký thì không chờ: không ký được còn tệ hơn gateway chưa kịp tải JWKS.
                .filter(p -> active.isEmpty() || !now.isBefore(p.signFromAt()));
        if (pending.isPresent()) {
            Instant retireAt = now.plus(timings.verifyTail());
            active.ifPresent(old -> repository.update(old.stopSigning(now, retireAt)));
            repository.update(pending.get().activate(now));
            outbox.append(OutboxPort.OutboxMessage.of("SigningKey", pending.get().kid(), Topics.SIGNING_KEY_ACTIVATED,
                    "SigningKeyActivated", new SigningKeyActivatedPayload(tenant.code(), pending.get().kid(),
                            active.map(SigningKey::kid).orElse(null), now, active.isPresent() ? retireAt : null)));
        }
        keys.stream()
                .filter(k -> k.status() == SigningKey.Status.VERIFY_ONLY && !now.isBefore(k.retireAt()))
                .forEach(k -> repository.update(k.retire()));
    }

    private SigningKey createPending(TenantView tenant, Instant signFromAt, UUID requestedBy) {
        KeyVaultPort.NewKeyVersion created = vault.createVersion(tenant.code());
        Instant now = clock.instant();
        SigningKey key = new SigningKey(tenant.id(), created.kid(), created.publicKeyPem(), created.privateKeyRef(),
                SigningKey.Status.PENDING, now, signFromAt, null, null);
        unitOfWork.run(() -> {
            repository.insert(key);
            outbox.append(OutboxPort.OutboxMessage.of("SigningKey", key.kid(), Topics.SIGNING_KEY_CREATED,
                    "SigningKeyCreated", new SigningKeyCreatedPayload(tenant.code(), key.kid(), now, signFromAt,
                            requestedBy)));
        });
        return key;
    }

    private static Optional<SigningKey> find(List<SigningKey> keys, SigningKey.Status status) {
        return keys.stream().filter(k -> k.status() == status).findFirst();
    }

    private static SigningKeyView view(SigningKey k) {
        return new SigningKeyView(k.kid(), k.status().name(), k.publishAt(), k.signFromAt(), k.signUntilAt(),
                k.retireAt());
    }
}
