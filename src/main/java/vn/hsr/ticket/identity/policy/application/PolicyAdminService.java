package vn.hsr.ticket.identity.policy.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi;
import vn.hsr.ticket.identity.policy.api.PolicyChangedPayload;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.policy.domain.PolicyFormatException;
import vn.hsr.ticket.identity.policy.domain.PolicyParserPort;
import vn.hsr.ticket.identity.policy.domain.StoredPolicy;
import vn.hsr.ticket.identity.policy.domain.TenantPolicyRepository;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Đề xuất và duyệt bốn mắt policy theo version. YAML được kiểm bằng đúng bộ đọc của {@link PolicyQueryService} lúc đề
 * xuất và kiểm lại lúc duyệt, nên bản có hiệu lực luôn nạp được. Duyệt xong thì xoá cache của instance này; instance
 * khác nhận bản mới sau tối đa TTL cache (60 giây).
 */
public class PolicyAdminService implements PolicyAdminApi {

    static final int MAX_YAML_LENGTH = 64 * 1024;

    private final TenantPolicyRepository repository;
    private final PolicyParserPort parser;
    private final TenantApi tenants;
    private final PolicyQueryService policies;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public PolicyAdminService(TenantPolicyRepository repository, PolicyParserPort parser, TenantApi tenants,
                              PolicyQueryService policies, OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.repository = repository;
        this.parser = parser;
        this.tenants = tenants;
        this.policies = policies;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    @Override
    public PolicyVersionView current(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return repository.findActiveDocument(tenant.id()).map(p -> view(tenant, p))
                .orElseGet(() -> new PolicyVersionView(tenant.code(), 0, null, null, null, null, null, null, null));
    }

    @Override
    public List<PolicyVersionView> history(String tenantCode) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return repository.history(tenant.id()).stream().map(p -> view(tenant, p)).toList();
    }

    @Override
    public PolicyVersionView version(String tenantCode, int version) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        return repository.findVersion(tenant.id(), version).map(p -> view(tenant, p))
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
    }

    @Override
    public PolicyVersionView propose(ProposePolicyCommand command) {
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        String yaml = command.yaml();
        if (yaml == null || yaml.isBlank() || yaml.length() > MAX_YAML_LENGTH) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "YAML trống hoặc dài quá 64 KiB");
        }
        validate(tenant, yaml);
        StoredPolicy draft = unitOfWork.execute(() -> {
            int active = repository.lockActive(tenant.id()).map(StoredPolicy::version).orElse(0);
            if (active != command.expectedVersion()) {
                throw new DomainException(IdentityError.VERSION_CONFLICT);
            }
            repository.findDraft(tenant.id()).ifPresent(pending -> {
                throw new DomainException(IdentityError.VERSION_CONFLICT,
                        "Đang có bản đề xuất version " + pending.version() + " chờ duyệt");
            });
            StoredPolicy policy = new StoredPolicy(repository.maxVersion(tenant.id()) + 1, StoredPolicy.DRAFT, yaml,
                    active, command.actorId(), clock.instant(), null, null);
            repository.insertDraft(tenant.id(), policy);
            return policy;
        });
        return view(tenant, draft);
    }

    @Override
    public PolicyVersionView approve(String tenantCode, int version, UUID approverId) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        StoredPolicy activated = unitOfWork.execute(() -> {
            int active = repository.lockActive(tenant.id()).map(StoredPolicy::version).orElse(0);
            StoredPolicy draft = repository.lockVersion(tenant.id(), version)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            draft.ensureApprovableBy(approverId);
            if (draft.baseVersion() == null || draft.baseVersion() != active) {
                throw new DomainException(IdentityError.VERSION_CONFLICT,
                        "Policy đã đổi kể từ lúc đề xuất, cần từ chối rồi đề xuất lại");
            }
            validate(tenant, draft.yaml());
            Instant now = clock.instant();
            repository.activateDraft(tenant.id(), version, approverId, now);
            outbox.append(OutboxPort.OutboxMessage.of("TenantPolicy", tenant.code(), Topics.POLICY_CHANGED,
                    "PolicyChanged", new PolicyChangedPayload(tenant.code(), version, active, sha256(draft.yaml()),
                            draft.createdBy(), approverId, now)));
            return new StoredPolicy(version, StoredPolicy.ACTIVE, draft.yaml(), draft.baseVersion(), draft.createdBy(),
                    draft.createdAt(), approverId, now);
        });
        policies.evict(tenant.id());
        return view(tenant, activated);
    }

    @Override
    public void reject(String tenantCode, int version, UUID actorId) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        unitOfWork.run(() -> {
            StoredPolicy draft = repository.lockVersion(tenant.id(), version)
                    .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
            draft.ensurePending();
            repository.rejectDraft(tenant.id(), version, actorId, clock.instant());
        });
    }

    private void validate(TenantView tenant, String yaml) {
        try {
            parser.parse(yaml, 0, TenantPolicy.defaults(tenant.realmType()));
        } catch (PolicyFormatException e) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, e.getMessage());
        }
    }

    private static PolicyVersionView view(TenantView tenant, StoredPolicy p) {
        return new PolicyVersionView(tenant.code(), p.version(), p.status(), p.yaml(), p.baseVersion(), p.createdBy(),
                p.createdAt(), p.decidedBy(), p.decidedAt());
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
