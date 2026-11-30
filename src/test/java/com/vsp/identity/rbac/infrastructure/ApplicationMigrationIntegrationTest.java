package com.vsp.identity.rbac.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Set;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Migration {@code identity.application}: đổi mã permission, gán application, trigger bất biến, trên PG16 thật. */
@Testcontainers
class ApplicationMigrationIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;

    private static final List<String> TICKET_ROLES = List.of(
            "MARKETING_MANAGER", "MARKETING_DEPUTY_MANAGER", "MARKETING_STAFF", "TICKET_OFFICE_MANAGER",
            "TICKET_OFFICE_DEPUTY", "COUNTER_AGENT", "COUNTER_SUPERVISOR", "REFUND_APPROVER", "OPS_MANAGER",
            "OPS_STAFF", "PRICING_MANAGER", "CUSTOMER_SUPPORT_LEAD", "CUSTOMER_SUPPORT_AGENT",
            "FINANCE_ACCOUNTANT", "AUDITOR");

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
    }

    private Set<String> permissionsOf(String roleCode) {
        return Set.copyOf(jdbc.sql("""
                SELECT p.permission_code FROM identity.role_permission rp
                JOIN identity.role r ON r.id = rp.role_id
                JOIN identity.permission p ON p.id = rp.permission_id
                WHERE r.role_code = :r""").param("r", roleCode).query(String.class).list());
    }

    private String appOfRole(String roleCode) {
        return jdbc.sql("""
                SELECT a.app_code FROM identity.role r JOIN identity.application a ON a.id = r.application_id
                WHERE r.role_code = :r""").param("r", roleCode).query(String.class).single();
    }

    private int appId(String code) {
        return jdbc.sql("SELECT id FROM identity.application WHERE app_code = :c").param("c", code)
                .query(Integer.class).single();
    }

    @Test
    void doi_ma_permission_giu_nguyen_ma_tran() {
        int bad = jdbc.sql("SELECT count(*) FROM identity.permission WHERE permission_code !~ "
                + "'^[a-z][a-z0-9-]*\\.[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$'").query(Integer.class).single();
        assertThat(bad).isZero();
        assertThat(permissionsOf("COUNTER_AGENT")).containsExactlyInAnyOrder(
                "ticket.booking.view", "ticket.booking.sell_counter", "ticket.booking.change",
                "ticket.ticket.reissue", "ticket.refund.request", "ticket.trip.view", "ticket.pricing.view");
        assertThat(permissionsOf("SYSTEM_ADMIN")).containsExactlyInAnyOrder(
                "identity.user.manage", "identity.role.approve", "identity.policy.manage", "identity.key.rotate",
                "identity.role.manage");
        assertThat(jdbc.sql("SELECT description_vi FROM identity.permission WHERE permission_code = "
                + "'ticket.campaign.manage'").query(String.class).single())
                .isEqualTo("Tạo, sửa, chạy chiến dịch marketing của Ticket");
    }

    @Test
    void role_thuoc_dung_application() {
        assertThat(appOfRole("SYSTEM_ADMIN")).isEqualTo("identity");
        assertThat(appOfRole("USER_ADMIN")).isEqualTo("identity");
        for (String role : TICKET_ROLES) {
            assertThat(appOfRole(role)).as(role).isEqualTo("ticket");
        }
        assertThat(jdbc.sql("""
                SELECT r.role_code FROM identity.role r JOIN identity.application a ON a.id = r.application_id
                WHERE a.app_code = 'ticket'""").query(String.class).list())
                .containsExactlyInAnyOrderElementsOf(TICKET_ROLES);
        assertThat(jdbc.sql("SELECT app_code FROM identity.application").query(String.class).list())
                .containsExactlyInAnyOrder("identity", "ticket", "notification", "file", "catalog", "job",
                        "customer");
    }

    @Test
    void permission_sai_tien_to_app_bi_tu_choi() {
        int notification = appId("notification");
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO identity.permission (permission_code, description_vi, "
                + "application_id) VALUES ('ticket.x.view', 'x', :a)").param("a", notification).update())
                .hasMessageContaining("ticket");
    }

    @Test
    void role_permission_khac_application_bi_tu_choi() {
        assertThatThrownBy(() -> jdbc.sql("""
                INSERT INTO identity.role_permission (role_id, permission_id)
                SELECT r.id, p.id FROM identity.role r, identity.permission p
                WHERE r.role_code = 'USER_ADMIN' AND p.permission_code = 'ticket.booking.view'""").update())
                .isInstanceOf(Exception.class);
    }

    @Test
    void ma_permission_hai_doan_bi_tu_choi() {
        int identity = appId("identity");
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO identity.permission (permission_code, description_vi, "
                + "application_id) VALUES ('foo.bar', 'x', :a)").param("a", identity).update())
                .hasMessageContaining("ck_permission_permission_code");
    }

    @Test
    void khong_co_role_permission_khac_application() {
        int mismatch = jdbc.sql("""
                SELECT count(*) FROM identity.role_permission rp
                JOIN identity.role r ON r.id = rp.role_id
                JOIN identity.permission p ON p.id = rp.permission_id
                WHERE r.application_id <> p.application_id""").query(Integer.class).single();
        assertThat(mismatch).isZero();
    }

    @Test
    void doi_application_cua_role_co_permission_khac_app_bi_tu_choi() {
        int notification = appId("notification");
        assertThatThrownBy(() -> jdbc.sql("UPDATE identity.role SET application_id = :a WHERE role_code = 'COUNTER_AGENT'")
                .param("a", notification).update())
                .satisfies(e -> assertThat(constraintOf(e)).isEqualTo("ck_role_permission_same_application"));
        assertThat(appOfRole("COUNTER_AGENT")).isEqualTo("ticket");
    }

    @Test
    void doi_application_cua_permission_dang_gan_role_khac_app_bi_tu_choi() {
        int notification = appId("notification");
        // Đổi cả mã cho khớp tiền tố app mới để chỉ còn bất biến role_permission chặn.
        assertThatThrownBy(() -> jdbc.sql("""
                UPDATE identity.permission SET application_id = :a, permission_code = 'notification.booking.view'
                WHERE permission_code = 'ticket.booking.view'""").param("a", notification).update())
                .satisfies(e -> assertThat(constraintOf(e)).isEqualTo("ck_role_permission_same_application"));
        assertThat(permissionsOf("COUNTER_AGENT")).contains("ticket.booking.view");
    }

    /** Tên ràng buộc PG trả về (trigger RAISE ... CONSTRAINT = ...). */
    private static String constraintOf(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof org.postgresql.util.PSQLException p && p.getServerErrorMessage() != null) {
                return p.getServerErrorMessage().getConstraint();
            }
        }
        return null;
    }

    private static Set<String> notif(String... suffixes) {
        return java.util.Arrays.stream(suffixes).map(x -> "notification." + x).collect(java.util.stream.Collectors.toSet());
    }

    @Test
    void seed_role_notification_dung_ma_tran() {
        Set<String> all = notif("dashboard.view", "message.view", "message.resend", "template.view",
                "template.manage", "channel.view", "channel.manage", "client.manage", "alert.manage", "audit.view");
        assertThat(permissionsOf("NOTIFICATION_ADMIN")).isEqualTo(all);
        assertThat(permissionsOf("NOTIFICATION_TEMPLATE_EDITOR"))
                .isEqualTo(notif("dashboard.view", "template.view", "template.manage"));
        assertThat(permissionsOf("NOTIFICATION_SUPPORT"))
                .isEqualTo(notif("dashboard.view", "message.view", "message.resend", "template.view"));
        assertThat(permissionsOf("NOTIFICATION_AUDITOR"))
                .isEqualTo(notif("dashboard.view", "message.view", "template.view", "channel.view", "audit.view"));
        for (String role : List.of("NOTIFICATION_ADMIN", "NOTIFICATION_TEMPLATE_EDITOR", "NOTIFICATION_SUPPORT",
                "NOTIFICATION_AUDITOR")) {
            assertThat(appOfRole(role)).as(role).isEqualTo("notification");
        }
        assertThat(isSensitive("NOTIFICATION_ADMIN")).isTrue();
        assertThat(isSensitive("NOTIFICATION_SUPPORT")).isFalse();
        assertThat(scopeKeys("NOTIFICATION_ADMIN")).isEmpty();
    }

    @Test
    void seed_role_catalog_dung_ma_tran() {
        Set<String> editor = Set.of("catalog.lookup.manage", "catalog.calendar.manage", "catalog.reference.manage",
                "catalog.setting.view", "catalog.import.execute");
        Set<String> admin = new java.util.HashSet<>(editor);
        admin.addAll(Set.of("catalog.setting.manage", "catalog.clock.manage"));
        assertThat(permissionsOf("CATALOG_ADMIN")).isEqualTo(admin);
        assertThat(permissionsOf("CATALOG_EDITOR")).isEqualTo(editor);
        assertThat(permissionsOf("CATALOG_CLOCK_OPERATOR")).containsExactly("catalog.clock.manage");
        for (String role : List.of("CATALOG_ADMIN", "CATALOG_EDITOR", "CATALOG_CLOCK_OPERATOR")) {
            assertThat(appOfRole(role)).as(role).isEqualTo("catalog");
        }
        assertThat(isSensitive("CATALOG_ADMIN")).isTrue();
        assertThat(isSensitive("CATALOG_EDITOR")).isFalse();
    }

    @Test
    void seed_role_job_dung_ma_tran() {
        assertThat(permissionsOf("JOB_ADMIN")).containsExactlyInAnyOrder("job.task.view", "job.task.operate",
                "job.task.manage", "job.definition.manage", "job.pgp_key.view", "job.pgp_key.manage");
        assertThat(permissionsOf("JOB_OPERATOR")).containsExactlyInAnyOrder("job.task.view", "job.task.operate");
        assertThat(permissionsOf("JOB_VIEWER")).containsExactly("job.task.view");
        assertThat(appOfRole("JOB_ADMIN")).isEqualTo("job");
        assertThat(isSensitive("JOB_ADMIN")).isTrue();
        assertThat(isSensitive("JOB_OPERATOR")).isFalse();
    }

    @Test
    void seed_role_file_dung_ma_tran() {
        Set<String> views = Set.of("file.asset.view", "file.history.view", "file.config.view");
        Set<String> admin = new java.util.HashSet<>(views);
        admin.add("file.config.manage");
        assertThat(permissionsOf("FILE_ADMIN")).isEqualTo(admin);
        assertThat(permissionsOf("FILE_VIEWER")).isEqualTo(views);
        for (String role : List.of("FILE_ADMIN", "FILE_VIEWER")) {
            assertThat(appOfRole(role)).as(role).isEqualTo("file");
        }
        assertThat(isSensitive("FILE_ADMIN")).isTrue();
        assertThat(isSensitive("FILE_VIEWER")).isFalse();
        assertThat(scopeKeys("FILE_ADMIN")).isEmpty();
    }

    @Test
    void seed_role_customer_dung_ma_tran() {
        assertThat(permissionsOf("CUSTOMER_CARE_AGENT"))
                .containsExactlyInAnyOrder("customer.account.view", "customer.account.manage");
        assertThat(permissionsOf("CUSTOMER_STATS_ANALYST"))
                .containsExactlyInAnyOrder("customer.stats.view", "customer.export.request");
        assertThat(permissionsOf("CUSTOMER_STATS_APPROVER"))
                .containsExactlyInAnyOrder("customer.stats.view", "customer.export.approve");
        assertThat(permissionsOf("CUSTOMER_ADMIN")).containsExactlyInAnyOrder("customer.account.view",
                "customer.account.manage", "customer.stats.view", "customer.export.request", "customer.export.approve");
        for (String role : List.of("CUSTOMER_CARE_AGENT", "CUSTOMER_STATS_ANALYST", "CUSTOMER_STATS_APPROVER",
                "CUSTOMER_ADMIN")) {
            assertThat(appOfRole(role)).as(role).isEqualTo("customer");
            assertThat(scopeKeys(role)).as(role).isEmpty();
            assertThat(isSensitive(role)).as(role).isEqualTo("CUSTOMER_ADMIN".equals(role));
        }
    }

    @Test
    void seed_app_access_manager() {
        assertThat(appOfRole("APP_ACCESS_MANAGER")).isEqualTo("identity");
        assertThat(isSensitive("APP_ACCESS_MANAGER")).isTrue();
        assertThat(scopeKeys("APP_ACCESS_MANAGER")).containsExactly("applications");
        assertThat(permissionsOf("APP_ACCESS_MANAGER")).containsExactlyInAnyOrder(
                "identity.app_access.grant", "identity.app_access.approve", "identity.staff.view");
    }

    private boolean isSensitive(String roleCode) {
        return jdbc.sql("SELECT is_sensitive FROM identity.role WHERE role_code = :r").param("r", roleCode)
                .query(Boolean.class).single();
    }

    private List<String> scopeKeys(String roleCode) {
        return List.of(jdbc.sql("SELECT required_scope_keys FROM identity.role WHERE role_code = :r")
                .param("r", roleCode).query((rs, i) -> (String[]) rs.getArray(1).getArray()).single());
    }
}
