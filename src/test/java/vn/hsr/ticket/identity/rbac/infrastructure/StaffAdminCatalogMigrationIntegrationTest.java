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
        assertThat(jdbc.sql("SELECT DISTINCT status FROM identity.role").query(String.class).list())
                .containsExactly("ACTIVE");
        assertThat(jdbc.sql("SELECT count(*) FROM identity.role WHERE updated_by_user_id IS NOT NULL")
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
}
