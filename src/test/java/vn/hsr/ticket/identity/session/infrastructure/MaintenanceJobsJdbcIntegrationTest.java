package vn.hsr.ticket.identity.session.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.account.infrastructure.persistence.JdbcUserAccountRepository;
import vn.hsr.ticket.identity.federation.api.FederatedLinkView;
import vn.hsr.ticket.identity.federation.infrastructure.persistence.JdbcFederationRepository;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcRbacRepository;
import vn.hsr.ticket.identity.session.domain.AuthSession;
import vn.hsr.ticket.identity.session.infrastructure.persistence.JdbcSessionRepository;

/**
 * Câu SQL của các job định kỳ (CLAUDE.md mục 3.4) trên PG16 thật. Các test dùng chung một DB nên mỗi test chỉ khẳng
 * định trên dòng của chính nó, mốc thời gian mỗi test một khoảng riêng.
 */
@Testcontainers
class MaintenanceJobsJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static int staffTenant;
    private static int customerTenant;

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        staffTenant = tenant("ticket-staff");
        customerTenant = tenant("ticket-customer");
    }

    private static int tenant(String code) {
        return jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = :c").param("c", code)
                .query(Integer.class).single();
    }

    private static UUID account(int tenant, String status, Instant createdAt, Instant lastLoginAt) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO identity.user_account (id, tenant_id, status, created_at, last_login_at)
                VALUES (:id, :t, :s, :c, :l)
                """).param("id", id).param("t", tenant).param("s", status).param("c", Timestamp.from(createdAt))
                .param("l", lastLoginAt == null ? null : Timestamp.from(lastLoginAt)).update();
        return id;
    }

    private static int role(String code) {
        return jdbc.sql("SELECT id FROM identity.role WHERE tenant_id = :t AND role_code = :c")
                .param("t", staffTenant).param("c", code).query(Integer.class).single();
    }

    @Test
    void tim_tai_khoan_khong_hoat_dong_theo_lan_dang_nhap_hoac_luc_tao() {
        var accounts = new JdbcUserAccountRepository(jdbc);
        Instant t0 = Instant.parse("2025-01-01T00:00:00Z");
        Instant cutoff = t0.plusSeconds(90L * 86400);
        UUID oldLogin = account(staffTenant, "ACTIVE", t0, t0.plusSeconds(60));
        UUID neverLogged = account(staffTenant, "ACTIVE", t0, null);
        UUID recent = account(staffTenant, "ACTIVE", t0, cutoff.plusSeconds(60));
        UUID disabled = account(staffTenant, "DISABLED", t0, t0);
        UUID customer = account(customerTenant, "ACTIVE", t0, t0);

        List<UUID> inactive = accounts.findInactiveIds(staffTenant, cutoff, 1000);

        assertThat(inactive).contains(oldLogin, neverLogged).doesNotContain(recent, disabled, customer);
    }

    @Test
    void xoa_phien_het_han_theo_lo_va_an_danh_ip_user_agent() {
        var sessions = new JdbcSessionRepository(jdbc);
        UUID user = account(staffTenant, "ACTIVE", Instant.parse("2019-01-01T00:00:00Z"), null);
        Instant t0 = Instant.parse("2019-01-01T00:00:00Z");
        List<UUID> expired = List.of(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID());
        for (UUID sid : expired) {
            sessions.save(new AuthSession(sid, staffTenant, user, "BO", null, List.of("mfa"), 2, t0,
                    t0.plusSeconds(3600), null, null, t0));
        }
        UUID live = UUID.randomUUID();
        Instant far = Instant.parse("2099-01-01T00:00:00Z");
        sessions.save(new AuthSession(live, staffTenant, user, "BO", null, List.of("mfa"), 2, t0, far, null, null, t0));
        jdbc.sql("UPDATE identity.auth_session SET ip_address = '10.0.0.1', user_agent = 'ua' WHERE id = :id")
                .param("id", live).update();

        Instant cutoff = Instant.parse("2019-06-01T00:00:00Z");
        assertThat(sessions.deleteExpiredBefore(cutoff, 2)).isEqualTo(2);
        assertThat(sessions.deleteExpiredBefore(cutoff, 2)).isOne();
        assertThat(expired).allSatisfy(sid -> assertThat(sessions.findById(sid)).isEmpty());
        assertThat(sessions.findById(live)).isPresent();

        assertThat(sessions.anonymizeCreatedBefore(cutoff, 100)).isGreaterThanOrEqualTo(1);
        assertThat(jdbc.sql("SELECT ip_address IS NULL AND user_agent IS NULL FROM identity.auth_session "
                + "WHERE id = :id").param("id", live).query(Boolean.class).single()).isTrue();
        assertThat(sessions.anonymizeCreatedBefore(cutoff, 100)).isZero();
    }

    @Test
    void het_han_chi_yeu_cau_con_pending_va_doc_lai_duoc_trang_thai_expired() {
        var rbac = new JdbcRbacRepository(jdbc, JsonMapper.builder().build());
        Instant t0 = Instant.parse("2025-03-01T00:00:00Z");
        UUID staff = account(staffTenant, "ACTIVE", t0, null);
        UUID admin1 = account(staffTenant, "ACTIVE", t0, null);
        UUID admin2 = account(staffTenant, "ACTIVE", t0, null);
        var pending = rbac.save(new RoleAssignmentRequest(UUID.randomUUID(), staff, role("SYSTEM_ADMIN"), admin1,
                Map.of(), t0));
        var rejected = new RoleAssignmentRequest(UUID.randomUUID(), staff, role("REFUND_APPROVER"), admin1, Map.of(),
                t0);
        rejected.reject(admin2, t0.plusSeconds(60));
        rbac.save(rejected);
        var fresh = rbac.save(new RoleAssignmentRequest(UUID.randomUUID(), staff, role("OPS_MANAGER"), admin1,
                Map.of(), t0.plusSeconds(10L * 86400)));

        Instant now = t0.plusSeconds(8L * 86400);
        assertThat(rbac.expirePendingRequests(t0.plusSeconds(86400), now)).isGreaterThanOrEqualTo(1);

        assertThat(rbac.findRequest(pending.id()).orElseThrow()).satisfies(q -> {
            assertThat(q.status()).isEqualTo(RoleAssignmentRequest.Status.EXPIRED);
            assertThat(q.decidedAt()).isEqualTo(now);
        });
        assertThat(rbac.findRequest(rejected.id()).orElseThrow().status())
                .isEqualTo(RoleAssignmentRequest.Status.REJECTED);
        assertThat(rbac.findRequest(fresh.id()).orElseThrow().status()).isEqualTo(RoleAssignmentRequest.Status.PENDING);
    }

    @Test
    void vai_tro_can_ra_soat_chi_gom_vai_tro_nhay_cam_active_qua_han() {
        var rbac = new JdbcRbacRepository(jdbc, JsonMapper.builder().build());
        Instant t0 = Instant.parse("2024-01-01T00:00:00Z");
        Instant cutoff = t0.plusSeconds(180L * 86400);
        UUID neverReviewed = account(staffTenant, "ACTIVE", t0, null);
        UUID reviewedLately = account(staffTenant, "ACTIVE", t0, null);
        UUID locked = account(staffTenant, "ACTIVE", t0, null);
        UUID plain = account(staffTenant, "ACTIVE", t0, null);
        int sysAdmin = role("SYSTEM_ADMIN");
        rbac.save(new UserRole(neverReviewed, sysAdmin, Map.of(), AssignmentStatus.ACTIVE, null, null,
                GrantSource.ADMIN, t0));
        rbac.save(new UserRole(reviewedLately, sysAdmin, Map.of(), AssignmentStatus.ACTIVE, cutoff.plusSeconds(60),
                null, GrantSource.ADMIN, t0));
        rbac.save(new UserRole(locked, sysAdmin, Map.of(), AssignmentStatus.LOCKED, null, null, GrantSource.ADMIN,
                t0));
        rbac.save(new UserRole(plain, role("AUDITOR"), Map.of(), AssignmentStatus.ACTIVE, null, null,
                GrantSource.ADMIN, t0));

        List<UUID> due = rbac.findRecertificationDue(staffTenant, cutoff, 1000).stream().map(UserRole::userId)
                .toList();

        assertThat(due).contains(neverReviewed).doesNotContain(reviewedLately, locked, plain);
    }

    @Test
    void liet_ke_lien_ket_theo_realm_va_provider() {
        var federation = new JdbcFederationRepository(jdbc, JsonMapper.builder().build());
        Instant t0 = Instant.parse("2025-05-01T00:00:00Z");
        UUID staff = account(staffTenant, "ACTIVE", t0, null);
        UUID customer = account(customerTenant, "ACTIVE", t0, null);
        String subject = "sub-" + UUID.randomUUID();
        federation.link(staffTenant, staff, "AUTHENTIK", "https://sso.test/application/o/ticket/", subject);
        federation.link(customerTenant, customer, "GOOGLE", "https://accounts.google.com", subject);

        assertThat(federation.listLinks(staffTenant, "AUTHENTIK"))
                .contains(new FederatedLinkView(staff, "https://sso.test/application/o/ticket/", subject))
                .noneSatisfy(l -> assertThat(l.userId()).isEqualTo(customer));
    }
}
