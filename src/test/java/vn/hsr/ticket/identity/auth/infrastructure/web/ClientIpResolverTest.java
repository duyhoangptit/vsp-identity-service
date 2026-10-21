package vn.hsr.ticket.identity.auth.infrastructure.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ClientIpResolverTest {

    @Test
    void lay_phan_tu_do_proxy_tin_cay_them_vao_o_cuoi_chuoi() {
        assertThat(ClientIpResolver.resolve("203.0.113.9", "10.0.0.1", 1)).isEqualTo("203.0.113.9");
    }

    @Test
    void ip_gia_do_client_chen_o_dau_bi_bo_qua() {
        assertThat(ClientIpResolver.resolve("6.6.6.6, 203.0.113.9", "10.0.0.1", 1)).isEqualTo("203.0.113.9");
    }

    @Test
    void hai_proxy_tin_cay_lay_phan_tu_thu_hai_tu_phai() {
        assertThat(ClientIpResolver.resolve("6.6.6.6, 203.0.113.9, 10.1.1.1", "10.0.0.1", 2))
                .isEqualTo("203.0.113.9");
    }

    @Test
    void khong_co_header_hoac_thieu_phan_tu_thi_dung_dia_chi_ket_noi() {
        assertThat(ClientIpResolver.resolve(null, "10.0.0.1", 1)).isEqualTo("10.0.0.1");
        assertThat(ClientIpResolver.resolve("  ", "10.0.0.1", 1)).isEqualTo("10.0.0.1");
        assertThat(ClientIpResolver.resolve("203.0.113.9", "10.0.0.1", 2)).isEqualTo("10.0.0.1");
    }

    @Test
    void khong_tin_proxy_nao_thi_bo_qua_header() {
        assertThat(ClientIpResolver.resolve("6.6.6.6", "10.0.0.1", 0)).isEqualTo("10.0.0.1");
    }
}
