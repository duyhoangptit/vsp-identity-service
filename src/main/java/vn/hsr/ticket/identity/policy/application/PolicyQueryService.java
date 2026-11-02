package vn.hsr.ticket.identity.policy.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import vn.hsr.ticket.identity.policy.api.PolicyApi;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.policy.domain.PolicyFormatException;
import vn.hsr.ticket.identity.policy.domain.TenantPolicyRepository;

/**
 * Nạp policy {@code ACTIVE} của tenant từ {@code tenant_policy}, cache có TTL (mục 6: 60 giây). Tenant chưa có policy
 * thì dùng {@link TenantPolicy#defaults}. Dòng ACTIVE hỏng (adapter đã ghi log) thì giữ bản đã nạp trước đó, chưa có
 * thì dùng mặc định: policy chỉ chứa giới hạn đã chốt, nên không chặn đăng nhập vì một lỗi cấu hình.
 */
public class PolicyQueryService implements PolicyApi {

    private record Entry(TenantPolicy policy, Instant loadedAt) {
    }

    private final TenantPolicyRepository repository;
    private final TenantApi tenants;
    private final Clock clock;
    private final Duration ttl;
    private final Map<Integer, Entry> byTenant = new ConcurrentHashMap<>();

    public PolicyQueryService(TenantPolicyRepository repository, TenantApi tenants, Clock clock, Duration ttl) {
        this.repository = repository;
        this.tenants = tenants;
        this.clock = clock;
        this.ttl = ttl;
    }

    @Override
    public TenantPolicy forTenant(int tenantId) {
        Entry cached = byTenant.get(tenantId);
        if (cached != null && clock.instant().isBefore(cached.loadedAt().plus(ttl))) {
            return cached.policy();
        }
        return load(tenants.requireById(tenantId), cached);
    }

    @Override
    public TenantPolicy forTenantCode(String tenantCode) {
        return forTenant(tenants.requireByCode(tenantCode).id());
    }

    /** Bỏ bản cache của tenant, lần đọc sau nạp lại từ DB (gọi sau khi công bố policy). */
    public void evict(int tenantId) {
        byTenant.remove(tenantId);
    }

    private TenantPolicy load(TenantView tenant, Entry previous) {
        TenantPolicy base = TenantPolicy.defaults(tenant.realmType());
        TenantPolicy policy;
        try {
            policy = repository.findActive(tenant.id(), base).orElse(base);
        } catch (PolicyFormatException e) {
            policy = previous != null ? previous.policy() : base;
        }
        byTenant.put(tenant.id(), new Entry(policy, clock.instant()));
        return policy;
    }
}
