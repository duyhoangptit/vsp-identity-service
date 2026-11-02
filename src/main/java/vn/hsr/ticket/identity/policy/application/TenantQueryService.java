package vn.hsr.ticket.identity.policy.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.policy.domain.Tenant;
import vn.hsr.ticket.identity.policy.domain.TenantRepository;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Tra cứu tenant. Dữ liệu ít đổi nên cache trong bộ nhớ có TTL (CLAUDE.md mục 6: 60 giây), để tenant bị vô hiệu
 * hay đổi issuer có hiệu lực mà không cần khởi động lại. Policy YAML của tenant do {@link PolicyQueryService} nạp.
 */
public class TenantQueryService implements TenantApi {

    private record Entry(TenantView view, Instant loadedAt) {
    }

    private final TenantRepository repository;
    private final Clock clock;
    private final Duration ttl;
    private final Map<String, Entry> byCode = new ConcurrentHashMap<>();
    private final Map<Integer, Entry> byId = new ConcurrentHashMap<>();

    public TenantQueryService(TenantRepository repository, Clock clock, Duration ttl) {
        this.repository = repository;
        this.clock = clock;
        this.ttl = ttl;
    }

    @Override
    public TenantView requireByCode(String code) {
        Entry cached = byCode.get(code);
        if (fresh(cached)) {
            return cached.view();
        }
        return remember(repository.findByCode(code).filter(Tenant::active), () -> byCode.remove(code));
    }

    @Override
    public TenantView requireById(int id) {
        Entry cached = byId.get(id);
        if (fresh(cached)) {
            return cached.view();
        }
        return remember(repository.findById(id).filter(Tenant::active), () -> byId.remove(id));
    }

    @Override
    public java.util.List<TenantView> listActive() {
        return repository.findAllActive().stream().map(TenantQueryService::view).toList();
    }

    private static TenantView view(Tenant tenant) {
        return new TenantView(tenant.id(), tenant.code(), tenant.realmType().name(), tenant.issuer());
    }

    private boolean fresh(Entry entry) {
        return entry != null && clock.instant().isBefore(entry.loadedAt().plus(ttl));
    }

    private TenantView remember(java.util.Optional<Tenant> found, Runnable evict) {
        Tenant tenant = found.orElseThrow(() -> {
            evict.run();
            return new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy tenant");
        });
        TenantView view = view(tenant);
        Entry entry = new Entry(view, clock.instant());
        byCode.put(view.code(), entry);
        byId.put(view.id(), entry);
        return view;
    }
}
