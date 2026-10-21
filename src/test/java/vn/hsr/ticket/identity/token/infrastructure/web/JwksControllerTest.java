package vn.hsr.ticket.identity.token.infrastructure.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.token.infrastructure.jwt.LocalSigningKeyProvider;

class JwksControllerTest {

    private final JwksController controller = new JwksController(new LocalSigningKeyProvider("k"),
            new TenantQueryService(new Fakes.MemoryTenantRepository(), new Fakes.MutableClock(),
                    java.time.Duration.ofSeconds(60)));

    @Test
    @SuppressWarnings("unchecked")
    void jwks_cua_tenant_co_khoa_rieng_va_cache_muoi_phut() {
        var response = controller.jwks("CUSTOMER");
        List<Map<String, Object>> keys = (List<Map<String, Object>>) response.getBody().get("keys");
        assertThat(keys).hasSize(1);
        assertThat(keys.get(0)).containsKey("kid").doesNotContainKey("d");
        assertThat(response.getHeaders().getCacheControl()).isEqualTo("max-age=600, public");
    }

    @Test
    void tenant_khong_ton_tai_tra_not_found_va_khong_sinh_khoa() {
        assertThatThrownBy(() -> controller.jwks("khong-co"))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.NOT_FOUND));
    }
}
