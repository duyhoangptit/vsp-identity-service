package vn.hsr.ticket.identity.staffbroker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.federation.api.OidcClientApi;
import vn.hsr.ticket.identity.federation.api.OidcClientApi.OidcIdentity;
import vn.hsr.ticket.identity.staffbroker.infrastructure.oidc.FederatedOidcClient;

class FederatedOidcClientTest {

    private final OidcClientApi oidc = mock(OidcClientApi.class);
    private final FederatedOidcClient client = new FederatedOidcClient(oidc);

    private IdpConfigView idp(Map<String, String> mapping) {
        return new IdpConfigView("AUTHENTIK", "c", "ref", "https://sso.test/", List.of(), mapping);
    }

    @Test
    void anh_xa_claim_mac_dinh_sang_danh_tinh_nhan_vien() {
        when(oidc.exchange(any(), anyString(), anyString(), anyString(), anyString())).thenReturn(new OidcIdentity(
                "https://sso.test/", "sub-1", Map.of("name", "Nguyễn Văn A", "employee_code", "NV001",
                "department", "OPS", "groups", List.of("ops-view", 7), "amr", List.of("pwd", "mfa"),
                "auth_time", Instant.ofEpochSecond(1_800_000_000L))));

        var identity = client.exchange(idp(Map.of()), "cb", "code", "v", "n");

        assertThat(identity.displayName()).isEqualTo("Nguyễn Văn A");
        assertThat(identity.employeeCode()).isEqualTo("NV001");
        assertThat(identity.department()).isEqualTo("OPS");
        assertThat(identity.groups()).containsExactly("ops-view");
        assertThat(identity.amr()).containsExactly("pwd", "mfa");
        assertThat(identity.authTime()).isEqualTo(Instant.ofEpochSecond(1_800_000_000L));
    }

    @Test
    void attribute_mapping_doi_ten_claim() {
        when(oidc.exchange(any(), anyString(), anyString(), anyString(), anyString())).thenReturn(new OidcIdentity(
                "https://sso.test/", "sub-1", Map.of("given", "B", "staff_no", "NV002", "roles", List.of("g1"))));

        var identity = client.exchange(idp(Map.of("displayName", "given", "employeeCode", "staff_no",
                "groups", "roles")), "cb", "code", "v", "n");

        assertThat(identity.displayName()).isEqualTo("B");
        assertThat(identity.employeeCode()).isEqualTo("NV002");
        assertThat(identity.groups()).containsExactly("g1");
        assertThat(identity.authTime()).isNull();
    }
}
