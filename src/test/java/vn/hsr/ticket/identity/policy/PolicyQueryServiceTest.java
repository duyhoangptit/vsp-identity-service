package vn.hsr.ticket.identity.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.application.PolicyQueryService;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.support.Fakes;

class PolicyQueryServiceTest {

    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final Fakes.MemoryTenantPolicyRepository repository = new Fakes.MemoryTenantPolicyRepository();
    private final PolicyQueryService service = new PolicyQueryService(repository,
            new TenantQueryService(new Fakes.MemoryTenantRepository(), clock, Duration.ofSeconds(60)), clock,
            Duration.ofSeconds(60));

    @Test
    void chua_co_policy_thi_dung_mac_dinh_theo_realm() {
        assertThat(service.forTenantCode("STAFF")).isEqualTo(TenantPolicy.defaults("STAFF"));
        assertThat(service.forTenant(1)).isEqualTo(TenantPolicy.defaults("CUSTOMER"));
    }

    @Test
    void doi_policy_co_hieu_luc_sau_ttl_cache() {
        assertThat(service.forTenant(2).session().maxActivePerUser()).isEqualTo(3);
        repository.yaml.put(2, "session:\n  maxActivePerUser: 2\n");

        assertThat(service.forTenant(2).session().maxActivePerUser()).isEqualTo(3);
        clock.advance(Duration.ofSeconds(61));
        assertThat(service.forTenantCode("STAFF").session().maxActivePerUser()).isEqualTo(2);
    }

    @Test
    void policy_moi_bi_hong_thi_giu_ban_da_nap_truoc() {
        repository.yaml.put(2, "session:\n  maxActivePerUser: 2\n");
        assertThat(service.forTenant(2).session().maxActivePerUser()).isEqualTo(2);

        repository.yaml.put(2, "session:\n  maxActivePerUser: 0\n");
        clock.advance(Duration.ofSeconds(61));

        assertThat(service.forTenant(2).session().maxActivePerUser()).isEqualTo(2);
    }

    @Test
    void policy_hong_ngay_tu_dau_thi_dung_mac_dinh() {
        repository.yaml.put(2, "sso:\n  requireAmr: []\n");

        assertThat(service.forTenant(2)).isEqualTo(TenantPolicy.defaults("STAFF"));
    }

    @Test
    void tenant_la_bao_khong_tim_thay() {
        assertThatThrownBy(() -> service.forTenantCode("la")).isInstanceOf(DomainException.class);
    }
}
