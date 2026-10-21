package vn.hsr.ticket.identity.account.infrastructure.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import vn.hsr.ticket.identity.account.domain.ConsentPurpose;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

class HttpConsentCatalogTest {

    private final RestClient.Builder builder = RestClient.builder().baseUrl("http://passenger.test");
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final HttpConsentCatalog catalog = new HttpConsentCatalog(builder.build());

    @Test
    void doc_danh_muc_tu_endpoint_noi_bo_cua_passenger() {
        server.expect(requestTo("http://passenger.test/internal/v1/consent-purposes"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("""
                        [{"purposeCode":"TERMS_OF_SERVICE","required":true,"policyVersion":"2026-10"},
                         {"purposeCode":"MARKETING","required":false,"policyVersion":"3"}]
                        """, MediaType.APPLICATION_JSON));
        assertThat(catalog.activePurposes()).containsExactly(
                new ConsentPurpose("TERMS_OF_SERVICE", true, "2026-10"), new ConsentPurpose("MARKETING", false, "3"));
    }

    @Test
    void passenger_tra_loi_5xx_thi_dependency_unavailable() {
        server.expect(requestTo("http://passenger.test/internal/v1/consent-purposes"))
                .andRespond(withServerError());
        assertThatThrownBy(catalog::activePurposes).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    @Test
    void phan_hoi_rong_hoac_khong_phai_json_hop_le_cung_la_dependency_unavailable() {
        server.expect(requestTo("http://passenger.test/internal/v1/consent-purposes"))
                .andRespond(withSuccess("khong phai json", MediaType.APPLICATION_JSON));
        assertThatThrownBy(catalog::activePurposes).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
    }
}
