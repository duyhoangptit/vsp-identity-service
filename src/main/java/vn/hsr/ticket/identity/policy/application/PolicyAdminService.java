package vn.hsr.ticket.identity.policy.application;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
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
 * Công bố policy theo version. YAML được kiểm bằng đúng bộ đọc của {@link PolicyQueryService} nên bản đã công bố luôn
 * nạp được. Cache của instance này bị xoá ngay; instance khác nhận bản mới sau tối đa TTL cache (60 giây).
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
                .orElseGet(() -> new PolicyVersionView(tenant.code(), 0, null, null, null, null));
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
    public PolicyVersionView publish(PublishPolicyCommand command) {
        TenantView tenant = tenants.requireByCode(command.tenantCode());
        String yaml = command.yaml();
        if (yaml == null || yaml.isBlank() || yaml.length() > MAX_YAML_LENGTH) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "YAML trống hoặc dài quá 64 KiB");
        }
        try {
            parser.parse(yaml, 0, TenantPolicy.defaults(tenant.realmType()));
        } catch (PolicyFormatException e) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, e.getMessage());
        }
        StoredPolicy published = unitOfWork.execute(() -> {
            int previous = repository.lockActive(tenant.id()).map(StoredPolicy::version).orElse(0);
            if (previous != command.expectedVersion()) {
                throw new DomainException(IdentityError.VERSION_CONFLICT);
            }
            Instant now = clock.instant();
            StoredPolicy policy = new StoredPolicy(repository.maxVersion(tenant.id()) + 1, StoredPolicy.ACTIVE, yaml,
                    command.actorId(), now, now);
            repository.activate(tenant.id(), policy);
            outbox.append(OutboxPort.OutboxMessage.of("TenantPolicy", tenant.code(), Topics.POLICY_CHANGED,
                    "PolicyChanged", new PolicyChangedPayload(tenant.code(), policy.version(), previous, sha256(yaml),
                            command.actorId(), now)));
            return policy;
        });
        policies.evict(tenant.id());
        return view(tenant, published);
    }

    private static PolicyVersionView view(TenantView tenant, StoredPolicy p) {
        return new PolicyVersionView(tenant.code(), p.version(), p.status(), p.yaml(), p.createdBy(), p.createdAt());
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
