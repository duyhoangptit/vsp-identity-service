package vn.hsr.ticket.identity.shared.infrastructure.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.RedisConnectionFailureException;

class ProblemExceptionHandlerTest {

    private final ProblemExceptionHandler handler = new ProblemExceptionHandler();

    @Test
    void redis_mat_ket_noi_tra_503_idn_5031() {
        var response = handler.dependencyUnavailable(new RedisConnectionFailureException("down"));
        assertThat(response.getStatusCode().value()).isEqualTo(503);
        assertThat(response.getBody().getProperties()).containsEntry("code", "IDN-5031");
    }

    @Test
    void redis_qua_thoi_gian_tra_503_idn_5031() {
        var response = handler.dependencyUnavailable(new QueryTimeoutException("timeout"));
        assertThat(response.getStatusCode().value()).isEqualTo(503);
        assertThat(response.getBody().getProperties()).containsEntry("code", "IDN-5031");
    }

    @Test
    void redis_system_exception_khi_failover_tra_503_idn_5031() {
        var response = handler.dependencyUnavailable(
                new org.springframework.data.redis.RedisSystemException("READONLY", new RuntimeException()));
        assertThat(response.getStatusCode().value()).isEqualTo(503);
        assertThat(response.getBody().getProperties()).containsEntry("code", "IDN-5031");
    }

    @Test
    void loi_khong_luong_truoc_tra_500_idn_5001() {
        var response = handler.unexpected(new IllegalStateException("boom"));
        assertThat(response.getStatusCode().value()).isEqualTo(500);
        assertThat(response.getBody().getProperties()).containsEntry("code", "IDN-5001");
    }

    @Test
    void thuoc_tinh_mo_rong_cua_domain_exception_vao_problem_json() {
        var response = handler.domain(new vn.hsr.ticket.identity.shared.kernel.DomainException(
                vn.hsr.ticket.identity.shared.kernel.IdentityError.ACCOUNT_NOT_REGISTERED)
                .with("registrationTicket", "t-1"));
        assertThat(response.getStatusCode().value()).isEqualTo(404);
        assertThat(response.getBody().getProperties()).containsEntry("registrationTicket", "t-1")
                .containsEntry("code", "IDN-4042");
    }
}
