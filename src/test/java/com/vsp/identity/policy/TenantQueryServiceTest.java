package com.vsp.identity.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import com.vsp.identity.policy.application.TenantQueryService;
import com.vsp.identity.policy.domain.RealmType;
import com.vsp.identity.policy.domain.Tenant;
import com.vsp.identity.policy.domain.TenantRepository;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.support.Fakes;

class TenantQueryServiceTest {

    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private int lookups;
    private boolean active = true;
    private String issuer = "https://id.test/a";
    private final TenantRepository repository = new TenantRepository() {
        @Override
        public Optional<Tenant> findByCode(String code) {
            lookups++;
            return Optional.of(new Tenant(1, "CUSTOMER", RealmType.CUSTOMER, issuer, active));
        }

        @Override
        public Optional<Tenant> findById(int id) {
            lookups++;
            return Optional.of(new Tenant(1, "CUSTOMER", RealmType.CUSTOMER, issuer, active));
        }

        @Override
        public java.util.List<Tenant> findAllActive() {
            return java.util.List.of();
        }
    };
    private final TenantQueryService service = new TenantQueryService(repository, clock, Duration.ofSeconds(60));

    @Test
    void trong_60_giay_doc_tu_cache() {
        service.requireByCode("CUSTOMER");
        clock.advance(Duration.ofSeconds(59));
        service.requireByCode("CUSTOMER");
        service.requireById(1);
        assertThat(lookups).isEqualTo(1);
    }

    @Test
    void het_ttl_thi_tenant_bi_vo_hieu_khong_con_duoc_phuc_vu() {
        service.requireByCode("CUSTOMER");
        active = false;
        clock.advance(Duration.ofSeconds(61));
        assertThatThrownBy(() -> service.requireByCode("CUSTOMER")).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.NOT_FOUND));
    }

    @Test
    void het_ttl_thi_issuer_moi_duoc_nap_lai() {
        service.requireById(1);
        issuer = "https://id.test/b";
        clock.advance(Duration.ofSeconds(61));
        assertThat(service.requireById(1).issuer()).isEqualTo("https://id.test/b");
    }
}
