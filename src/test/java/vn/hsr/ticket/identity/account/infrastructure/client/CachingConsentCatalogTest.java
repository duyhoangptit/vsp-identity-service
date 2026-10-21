package vn.hsr.ticket.identity.account.infrastructure.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.account.domain.ConsentCatalogPort;
import vn.hsr.ticket.identity.account.domain.ConsentPurpose;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Fakes;

class CachingConsentCatalogTest {

    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final AtomicInteger calls = new AtomicInteger();
    private boolean down;
    private String version = "v1";
    private final ConsentCatalogPort source = () -> {
        calls.incrementAndGet();
        if (down) {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
        return List.of(new ConsentPurpose("TERMS_OF_SERVICE", true, version));
    };
    private final CachingConsentCatalog catalog =
            new CachingConsentCatalog(source, clock, Duration.ofMinutes(5), Duration.ofHours(1));

    @Test
    void trong_5_phut_chi_goi_passenger_mot_lan() {
        catalog.activePurposes();
        clock.advance(Duration.ofMinutes(4));
        catalog.activePurposes();
        assertThat(calls).hasValue(1);
    }

    @Test
    void het_ttl_thi_lam_moi_va_lay_phien_ban_moi() {
        catalog.activePurposes();
        version = "v2";
        clock.advance(Duration.ofMinutes(6));
        assertThat(catalog.activePurposes()).extracting(ConsentPurpose::policyVersion).containsExactly("v2");
        assertThat(calls).hasValue(2);
    }

    @Test
    void passenger_loi_thi_dung_ban_cu_toi_da_mot_gio() {
        catalog.activePurposes();
        down = true;
        clock.advance(Duration.ofMinutes(30));
        assertThat(catalog.activePurposes()).hasSize(1);
        clock.advance(Duration.ofMinutes(31));
        assertThatThrownBy(catalog::activePurposes).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    @Test
    void chua_co_cache_ma_passenger_loi_thi_fail_closed() {
        down = true;
        assertThatThrownBy(catalog::activePurposes).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }
}
