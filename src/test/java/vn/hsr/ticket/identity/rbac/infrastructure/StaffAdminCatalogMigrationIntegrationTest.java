package vn.hsr.ticket.identity.rbac.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationVersion;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Migration {@code V202611281000}: grant_reason, role.status, quyền identity.role.manage, tắt duyệt chéo policy seed. */
@Testcontainers
class StaffAdminCatalogMigrationIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;

    private static Flyway flyway(DataSource dataSource, String target) {
        var config = Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity");
        if (target != null) {
            config.target(MigrationVersion.fromVersion(target));
        }
        return config.load();
    }

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        flyway(dataSource, null).migrate();
        jdbc = JdbcClient.create(dataSource);
    }

    private static List<String> permissionsOf(JdbcClient db, String roleCode) {
        return db.sql("""
                SELECT p.permission_code FROM identity.role_permission rp
                JOIN identity.role r ON r.id = rp.role_id JOIN identity.permission p ON p.id = rp.permission_id
                WHERE r.role_code = :r""").param("r", roleCode).query(String.class).list();
    }

    @Test
    void migration_tao_cot_va_quyen_role_manage() {
        jdbc.sql("SELECT grant_reason FROM identity.user_role LIMIT 1").query(String.class).optional();
        assertThat(jdbc.sql("SELECT DISTINCT status FROM identity.role WHERE role_code <> 'REPORT_EXPORTER'").query(String.class).list())
                .containsExactly("ACTIVE");
        assertThat(jdbc.sql("SELECT count(*) FROM identity.role WHERE updated_by_user_id IS NOT NULL AND role_code <> 'REPORT_EXPORTER'")
                .query(Long.class).single()).isZero();
        assertThat(jdbc.sql("""
                SELECT a.app_code FROM identity.permission p JOIN identity.application a ON a.id = p.application_id
                WHERE p.permission_code = 'identity.role.manage'""").query(String.class).single()).isEqualTo("identity");
        assertThat(permissionsOf(jdbc, "SYSTEM_ADMIN")).contains("identity.role.manage");
        assertThat(permissionsOf(jdbc, "USER_ADMIN")).doesNotContain("identity.role.manage");
        assertThat(jdbc.sql("SELECT count(*) FROM identity.permission WHERE created_at IS NULL OR updated_at IS NULL")
                .query(Long.class).single()).isZero();
    }

    @Test
    void policy_staff_tat_duyet_cheo() {
        var rows = jdbc.sql("""
                SELECT p.version || ':' || p.status FROM identity.tenant_policy p
                JOIN identity.tenant t ON t.id = p.tenant_id WHERE t.tenant_code = 'ticket-staff' ORDER BY p.version""")
                .query(String.class).list();
        assertThat(rows).containsExactly("1:ARCHIVED", "2:ACTIVE");
        String yaml = jdbc.sql("""
                SELECT p.policy_yaml FROM identity.tenant_policy p JOIN identity.tenant t ON t.id = p.tenant_id
                WHERE t.tenant_code = 'ticket-staff' AND p.status = 'ACTIVE'""").query(String.class).single();
        assertThat(yaml).contains("fourEyesApproval: false").doesNotContain("fourEyesApproval: true")
                .contains("version: 2");
        assertThat(jdbc.sql("""
                SELECT count(*) FROM identity.tenant_policy p JOIN identity.tenant t ON t.id = p.tenant_id
                WHERE t.tenant_code = 'ticket-customer'""").query(Long.class).single()).isEqualTo(1);
    }

    @Test
    void policy_da_doi_khong_bi_ghi_de() {
        jdbc.sql("CREATE DATABASE changed_policy").update();
        String url = PG.getJdbcUrl().replaceFirst("/[^/?]+(\\?|$)", "/changed_policy$1");
        var dataSource = new DriverManagerDataSource(url, PG.getUsername(), PG.getPassword());
        flyway(dataSource, "202611251000").migrate();
        var db = JdbcClient.create(dataSource);
        db.sql("""
                UPDATE identity.tenant_policy SET status = 'ARCHIVED'
                WHERE tenant_id = (SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff')""").update();
        db.sql("""
                INSERT INTO identity.tenant_policy (tenant_id, version, policy_yaml, status, effective_from, base_version)
                SELECT id, 2, 'version: 2\nroles:\n  fourEyesApproval: true\n', 'ACTIVE', now(), 1
                FROM identity.tenant WHERE tenant_code = 'ticket-staff'""").update();

        flyway(dataSource, null).migrate();

        var rows = db.sql("""
                SELECT p.version || ':' || p.status FROM identity.tenant_policy p
                JOIN identity.tenant t ON t.id = p.tenant_id WHERE t.tenant_code = 'ticket-staff' ORDER BY p.version""")
                .query(String.class).list();
        assertThat(rows).containsExactly("1:ARCHIVED", "2:ACTIVE");
        assertThat(db.sql("""
                SELECT policy_yaml FROM identity.tenant_policy WHERE status = 'ACTIVE'
                AND tenant_id = (SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff')""")
                .query(String.class).single()).contains("fourEyesApproval: true");
    }

    @Test
    void ghi_danh_muc_ma_quyen_va_vai_tro() {
        var permissions = new vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcPermissionRepository(jdbc);
        var catalog = new vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcRoleCatalogRepository(jdbc);
        var roles = new vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcRoleRepository(jdbc);
        int ticketApp = jdbc.sql("SELECT id FROM identity.application WHERE app_code = 'ticket'").query(Integer.class)
                .single();
        int staffTenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff'")
                .query(Integer.class).single();

        var created = permissions.insert("ticket.report.export", ticketApp, "Xuất báo cáo");
        assertThat(created.application()).isEqualTo("ticket");
        permissions.updateDescription("ticket.report.export", "Xuất file");
        assertThat(permissions.findByCode("ticket.report.export").orElseThrow().descriptionVi()).isEqualTo("Xuất file");
        assertThat(permissions.inAnyRole("ticket.report.export")).isFalse();

        var role = catalog.insert(staffTenant, "REPORT_EXPORTER", "Xuất báo cáo", "ticket", false, List.of("branchIds"),
                null);
        assertThat(role.status()).isEqualTo("ACTIVE");
        assertThat(role.requiredScopeKeys()).containsExactly("branchIds");
        catalog.replacePermissions(role.id(), java.util.Set.of("ticket.report.export", "ticket.trip.view"));
        assertThat(permissions.inAnyRole("ticket.report.export")).isTrue();
        assertThat(permissions.activeRoleCounts()).containsEntry("ticket.report.export", 1);
        var locked = catalog.lockByCode(staffTenant, "REPORT_EXPORTER").orElseThrow();
        assertThat(locked.permissions()).containsExactlyInAnyOrder("ticket.report.export", "ticket.trip.view");
        catalog.update(role.id(), "Xuất BC", true, List.of(), null);
        var after = roles.findById(role.id()).orElseThrow();
        assertThat(after.nameVi()).isEqualTo("Xuất BC");
        assertThat(after.sensitive()).isTrue();
        assertThat(after.version()).isEqualTo(role.version() + 1);
        catalog.replacePermissions(role.id(), java.util.Set.of("ticket.trip.view"));
        assertThat(roles.findById(role.id()).orElseThrow().permissions()).containsExactly("ticket.trip.view");
        assertThat(catalog.holderCounts(staffTenant)).doesNotContainKey(role.id());
        assertThat(catalog.hasPendingRequest(role.id())).isFalse();
        catalog.archive(role.id(), null);
        assertThat(roles.findById(role.id()).orElseThrow().archived()).isTrue();
        assertThat(permissions.activeRoleCounts()).doesNotContainKey("ticket.report.export");
        permissions.delete("ticket.report.export");
        assertThat(permissions.findByCode("ticket.report.export")).isEmpty();
        assertThat(new vn.hsr.ticket.identity.staffbroker.infrastructure.persistence.JdbcGroupMappingAdapter(jdbc)
                .isMapped(role.id())).isFalse();
    }
}
