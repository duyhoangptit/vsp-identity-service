package vn.hsr.ticket.identity.staffbroker.infrastructure.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.domain.IdpUserDirectoryPort.IdpUser;

class AuthentikUserDirectoryTest {

    private static final String ISSUER = "https://sso.test/application/o/ticket/";
    private static final String PAGE = "https://sso.test/api/v3/core/users/?page=%d&page_size=200&include_groups=false";

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

    private AuthentikUserDirectory directory(String apiUrl, String subjectField) {
        return new AuthentikUserDirectory(builder.build(), JsonMapper.builder().build(), apiUrl, "tok", subjectField);
    }

    @Test
    void doc_moi_trang_theo_pagination_next_va_lay_subject_theo_truong_cau_hinh() {
        server.expect(requestTo(PAGE.formatted(1))).andExpect(method(HttpMethod.GET))
                .andExpect(header("Authorization", "Bearer tok"))
                .andRespond(withSuccess("""
                        {"pagination": {"next": 2, "current": 1},
                         "results": [{"uid": "h-1", "username": "a", "is_active": true},
                                     {"uid": "h-2", "username": "b", "is_active": false}]}
                        """, MediaType.APPLICATION_JSON));
        server.expect(requestTo(PAGE.formatted(2)))
                .andRespond(withSuccess("""
                        {"pagination": {"next": 0, "current": 2},
                         "results": [{"uid": "h-3", "username": "c", "is_active": true}, {"username": "khong-uid"}]}
                        """, MediaType.APPLICATION_JSON));

        assertThat(directory(null, "uid").listUsers(ISSUER)).containsExactly(new IdpUser("h-1", true),
                new IdpUser("h-2", false), new IdpUser("h-3", true));
        server.verify();
    }

    @Test
    void subject_lay_tu_thuoc_tinh_long_nhau_va_api_url_cau_hinh_rieng() {
        server.expect(requestTo("https://api.sso.test/api/v3/core/users/?page=1&page_size=200&include_groups=false"))
                .andRespond(withSuccess("""
                        {"pagination": {"next": 0},
                         "results": [{"uid": "h-1", "is_active": true, "attributes": {"upn": "a@corp.vn"}}]}
                        """, MediaType.APPLICATION_JSON));

        assertThat(directory("https://api.sso.test/", "attributes.upn").listUsers(ISSUER))
                .containsExactly(new IdpUser("a@corp.vn", true));
    }

    @Test
    void authentik_loi_hoac_phan_hoi_la_thi_dependency_unavailable() {
        server.expect(requestTo(PAGE.formatted(1))).andRespond(withStatus(HttpStatus.FORBIDDEN));
        assertThatThrownBy(() -> directory(null, "uid").listUsers(ISSUER))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));

        server.reset();
        server.expect(requestTo(PAGE.formatted(1)))
                .andRespond(withSuccess("{\"detail\": \"x\"}", MediaType.APPLICATION_JSON));
        assertThatThrownBy(() -> directory(null, "uid").listUsers(ISSUER)).isInstanceOf(DomainException.class);
    }

    @Test
    void thieu_api_token_thi_khong_khoi_dong() {
        assertThatThrownBy(() -> new AuthentikUserDirectory(builder.build(), JsonMapper.builder().build(), null, " ",
                "uid")).isInstanceOf(IllegalStateException.class);
    }
}
