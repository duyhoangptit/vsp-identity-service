package vn.hsr.ticket.identity.policy.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.policy.domain.PolicyFormatException;
import vn.hsr.ticket.identity.policy.infrastructure.persistence.JdbcTenantPolicyRepository;
import vn.hsr.ticket.identity.policy.infrastructure.yaml.YamlPolicyParser;

/** Policy seed đọc được từ PostgreSQL thật; chỉ bản ACTIVE được nạp, bản hỏng báo lỗi thay vì âm thầm bỏ qua. */
@Testcontainers
class TenantPolicyJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static JdbcTenantPolicyRepository repository;

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        repository = new JdbcTenantPolicyRepository(jdbc, new YamlPolicyParser());
    }

    private static int tenant(String code) {
        return jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = :code").param("code", code)
                .query(Integer.class).single();
    }

    @Test
    void policy_seed_cua_hai_realm_duoc_nap() {
        TenantPolicy staff = repository.findActive(tenant("ticket-staff"), TenantPolicy.defaults("STAFF")).orElseThrow();
        TenantPolicy customer = repository.findActive(tenant("ticket-customer"), TenantPolicy.defaults("CUSTOMER"))
                .orElseThrow();

        assertThat(staff.version()).isEqualTo(1);
        assertThat(staff.session().absoluteTtl()).isEqualTo(Duration.ofHours(8));
        assertThat(staff.stepUp().maxAge()).isEqualTo(Duration.ofMinutes(10));
        assertThat(customer.session().maxActivePerUser()).isEqualTo(5);
        assertThat(customer.mfa().triggeredBy(TenantPolicy.TRIGGER_NEW_DEVICE)).isTrue();
    }

    @Test
    void chi_nap_ban_active_va_ban_hong_bao_loi() {
        int advertiser = tenant("ticket-advertiser");
        assertThat(repository.findActive(advertiser, TenantPolicy.defaults("ADVERTISER"))).isEmpty();
        jdbc.sql("INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status) "
                        + "VALUES (:t, 1, 'session: { maxActivePerUser: 2 }', 'DRAFT')")
                .param("t", advertiser).update();
        assertThat(repository.findActive(advertiser, TenantPolicy.defaults("ADVERTISER"))).isEmpty();

        jdbc.sql("INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status) "
                        + "VALUES (:t, 2, 'session: { maxActivePerUser: 0 }', 'ACTIVE')")
                .param("t", advertiser).update();
        assertThatThrownBy(() -> repository.findActive(advertiser, TenantPolicy.defaults("ADVERTISER")))
                .isInstanceOf(PolicyFormatException.class);
    }
}
