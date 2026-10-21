package vn.hsr.ticket.identity.token.infrastructure.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.ECKey;
import org.junit.jupiter.api.Test;

class LocalSigningKeyProviderTest {

    private final LocalSigningKeyProvider provider = new LocalSigningKeyProvider("k");

    @Test
    void moi_realm_co_khoa_va_kid_rieng() {
        ECKey customer = provider.activeKey("ticket-customer");
        ECKey staff = provider.activeKey("ticket-staff");
        assertThat(customer.getKeyID()).startsWith("k-ticket-customer-");
        assertThat(staff.getKeyID()).startsWith("k-ticket-staff-");
        assertThat(customer.toPublicJWK().getX()).isNotEqualTo(staff.toPublicJWK().getX());
    }

    @Test
    void cung_realm_tra_cung_mot_khoa() {
        assertThat(provider.activeKey("ticket-staff")).isSameAs(provider.activeKey("ticket-staff"));
    }

    @Test
    void jwks_chi_chua_khoa_cong_khai_cua_dung_realm() {
        provider.activeKey("ticket-staff");
        var keys = provider.publicKeys("ticket-customer");
        assertThat(keys).extracting(ECKey::getKeyID).containsExactly(provider.activeKey("ticket-customer").getKeyID());
        assertThat(keys).allMatch(key -> !key.isPrivate());
    }

    @Test
    void hai_tien_trinh_cung_cau_hinh_khong_bao_gio_trung_kid() {
        var other = new LocalSigningKeyProvider("k");
        assertThat(other.activeKey("ticket-customer").getKeyID())
                .isNotEqualTo(provider.activeKey("ticket-customer").getKeyID());
    }
}
