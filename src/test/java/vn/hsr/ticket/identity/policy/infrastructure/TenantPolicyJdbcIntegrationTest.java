package vn.hsr.ticket.identity.policy.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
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
import vn.hsr.ticket.identity.policy.domain.StoredPolicy;
import vn.hsr.ticket.identity.policy.infrastructure.persistence.JdbcTenantPolicyRepository;
import vn.hsr.ticket.identity.policy.infrastructure.yaml.YamlPolicyParser;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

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

        // V202611281000 thay bản seed bằng version 2 (tắt duyệt chéo gán vai trò).
        assertThat(staff.version()).isEqualTo(2);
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

    @Test
    void de_xuat_duyet_tu_choi_va_rang_buoc_bon_mat_trong_db() {
        int tenantId = jdbc.sql("INSERT INTO identity.tenant (tenant_code, realm_type, issuer) "
                        + "VALUES ('ticket-policy-it', 'CUSTOMER', 'http://localhost/t/ticket-policy-it') RETURNING id")
                .query(Integer.class).single();
        UUID proposer = UUID.randomUUID();
        UUID approver = UUID.randomUUID();
        Instant at = Instant.parse("2026-11-02T03:00:00Z");
        assertThat(repository.maxVersion(tenantId)).isZero();

        repository.insertDraft(tenantId, draft(1, "session: { maxActivePerUser: 2 }", 0, proposer, at));
        assertThat(repository.findDraft(tenantId)).get().satisfies(p -> assertThat(p.baseVersion()).isZero());
        // Mỗi tenant tối đa một bản chờ duyệt (chỉ mục duy nhất).
        assertThatThrownBy(() -> repository.insertDraft(tenantId, draft(2, "{}", 0, proposer, at)))
                .satisfies(e -> assertThat(((DomainException) e).error()).isEqualTo(IdentityError.VERSION_CONFLICT));
        repository.activateDraft(tenantId, 1, approver, at.plusSeconds(60));

        repository.insertDraft(tenantId, draft(2, "session: { maxActivePerUser: 4 }", 1, proposer, at));
        repository.activateDraft(tenantId, 2, approver, at.plusSeconds(120));
        repository.insertDraft(tenantId, draft(3, "session: { maxActivePerUser: 5 }", 2, proposer, at));
        repository.rejectDraft(tenantId, 3, proposer, at.plusSeconds(180));

        assertThat(repository.lockActive(tenantId)).get().satisfies(p -> {
            assertThat(p.version()).isEqualTo(2);
            assertThat(p.baseVersion()).isEqualTo(1);
            assertThat(p.createdBy()).isEqualTo(proposer);
            assertThat(p.decidedBy()).isEqualTo(approver);
            assertThat(p.decidedAt()).isEqualTo(at.plusSeconds(120));
        });
        assertThat(repository.history(tenantId))
                .extracting(StoredPolicy::version, StoredPolicy::status, StoredPolicy::yaml)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(3, "REJECTED", null),
                        org.assertj.core.groups.Tuple.tuple(2, "ACTIVE", null),
                        org.assertj.core.groups.Tuple.tuple(1, "ARCHIVED", null));
        assertThat(repository.findDraft(tenantId)).isEmpty();
        assertThat(repository.lockVersion(tenantId, 1)).get()
                .satisfies(p -> assertThat(p.yaml()).isEqualTo("session: { maxActivePerUser: 2 }"));
        assertThat(repository.findActive(tenantId, TenantPolicy.defaults("CUSTOMER"))).get()
                .satisfies(p -> assertThat(p.session().maxActivePerUser()).isEqualTo(4));
        assertThat(jdbc.sql("SELECT effective_from FROM identity.tenant_policy WHERE tenant_id = :t AND version = 3")
                .param("t", tenantId).query(java.sql.Timestamp.class).optional()).isEmpty();

        // Đã quyết thì không quyết lại.
        assertThatThrownBy(() -> repository.rejectDraft(tenantId, 2, approver, at))
                .satisfies(e -> assertThat(((DomainException) e).error()).isEqualTo(IdentityError.VERSION_CONFLICT));
        // Ràng buộc DB: người đề xuất không tự kích hoạt được, kể cả khi bỏ qua tầng ứng dụng.
        repository.insertDraft(tenantId, draft(4, "{}", 2, proposer, at));
        assertThatThrownBy(() -> repository.activateDraft(tenantId, 4, proposer, at))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
    }

    private static StoredPolicy draft(int version, String yaml, int base, UUID proposer, Instant at) {
        return new StoredPolicy(version, StoredPolicy.DRAFT, yaml, base, proposer, at, null, null);
    }
}
