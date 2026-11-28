package vn.hsr.ticket.identity.session.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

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
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcRbacRepository;
import vn.hsr.ticket.identity.session.domain.AuthSession;
import vn.hsr.ticket.identity.session.infrastructure.persistence.JdbcSessionRepository;

/** {@code auth_session.last_active_at} và {@code user_role.grant_source}/{@code granted_by_user_id} trên PG16 thật. */
@Testcontainers
class SessionAndRoleJdbcIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static JdbcClient jdbc;
    private static int staffTenant;
    private static final Instant T0 = Instant.parse("2026-10-25T08:00:00Z");

    @BeforeAll
    static void migrate() {
        var dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        Flyway.configure().dataSource(dataSource)
                .locations("filesystem:src/main/resources/db/migration/platform",
                        "filesystem:src/main/resources/db/migration/identity")
                .schemas("identity").table("flyway_schema_history_identity")
                .load().migrate();
        jdbc = JdbcClient.create(dataSource);
        staffTenant = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-staff'")
                .query(Integer.class).single();
    }

    private UUID user() {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO identity.user_account (id, tenant_id, status) VALUES (:u, :t, 'ACTIVE')")
                .param("u", id).param("t", staffTenant).update();
        return id;
    }

    @Test
    void last_active_at_chi_tien_len() {
        var sessions = new JdbcSessionRepository(jdbc);
        UUID sid = UUID.randomUUID();
        var session = new AuthSession(sid, staffTenant, user(), "BO", null, List.of("fed", "mfa"), 2, T0,
                T0.plusSeconds(8 * 3600), null, null, T0);
        sessions.save(session);

        session.touch(T0.plusSeconds(600));
        sessions.save(session);
        assertThat(sessions.findById(sid).orElseThrow().lastActiveAt()).isEqualTo(T0.plusSeconds(600));

        // Bản ghi cũ hơn (vd request chậm) không kéo mốc lùi lại.
        sessions.save(new AuthSession(sid, staffTenant, session.userId(), "BO", null, List.of("fed", "mfa"), 2, T0,
                T0.plusSeconds(8 * 3600), null, null, T0.plusSeconds(60)));
        assertThat(sessions.findById(sid).orElseThrow().lastActiveAt()).isEqualTo(T0.plusSeconds(600));
    }

    @Test
    void phien_luu_va_tach_user_device_id() {
        var sessions = new JdbcSessionRepository(jdbc);
        UUID userId = user();
        UUID device = UUID.randomUUID();
        jdbc.sql("INSERT INTO identity.user_device (id, tenant_id, user_id, platform_code, device_hash) "
                + "VALUES (:id, :t, :u, 'IOS', :h)").param("id", device).param("t", staffTenant)
                .param("u", userId).param("h", new byte[] {1, 2, 3}).update();
        UUID sid = UUID.randomUUID();
        var session = new AuthSession(sid, staffTenant, userId, "APP", null, List.of("devkey"), 2, T0,
                T0.plusSeconds(3600), null, null, T0, T0, null, device);
        sessions.save(session);

        assertThat(sessions.findById(sid).orElseThrow().userDeviceId()).isEqualTo(device);
        assertThat(sessions.findActiveByDevice(userId, device, T0)).extracting(AuthSession::id).containsExactly(sid);

        session.revoke(T0.plusSeconds(10), "DEVICE_REVOKED");
        sessions.save(session);
        assertThat(sessions.findById(sid).orElseThrow().revokeReason()).isEqualTo("DEVICE_REVOKED");

        sessions.detachDevices(userId);
        assertThat(sessions.findById(sid).orElseThrow().userDeviceId()).isNull();
    }

    private AuthSession newSession() {
        return new AuthSession(UUID.randomUUID(), staffTenant, user(), "BO", null, List.of("fed", "mfa"), 2, T0,
                T0.plusSeconds(8 * 3600), null, null, T0);
    }

    @Test
    void ban_doc_cu_ghi_de_sau_khi_thu_hoi_khong_lam_phien_song_lai() {
        var sessions = new JdbcSessionRepository(jdbc);
        AuthSession original = newSession();
        sessions.save(original);
        AuthSession stale = sessions.findById(original.id()).orElseThrow();
        AuthSession other = sessions.findById(original.id()).orElseThrow();

        // Request khác (logout, admin) thu hồi phiên sau khi bản stale đã được đọc.
        other.revoke(T0.plusSeconds(100), "LOGOUT");
        sessions.save(other);
        stale.touch(T0.plusSeconds(200));
        sessions.save(stale);

        AuthSession stored = sessions.findById(original.id()).orElseThrow();
        assertThat(stored.revokedAt()).isEqualTo(T0.plusSeconds(100));
        assertThat(stored.revokeReason()).isEqualTo("LOGOUT");
    }

    @Test
    void touch_chi_ap_cho_phien_chua_thu_hoi_va_khong_lui_moc() {
        var sessions = new JdbcSessionRepository(jdbc);
        AuthSession active = newSession();
        sessions.save(active);
        sessions.touch(active.id(), T0.plusSeconds(600));
        sessions.touch(active.id(), T0.plusSeconds(300));
        assertThat(sessions.findById(active.id()).orElseThrow().lastActiveAt()).isEqualTo(T0.plusSeconds(600));

        AuthSession revoked = newSession();
        revoked.revoke(T0.plusSeconds(10), "LOGOUT");
        sessions.save(revoked);
        sessions.touch(revoked.id(), T0.plusSeconds(600));
        assertThat(sessions.findById(revoked.id()).orElseThrow().lastActiveAt()).isEqualTo(T0);
    }

    @Test
    void nguon_cap_va_nguoi_cap_vai_tro_duoc_luu() {
        var rbac = new JdbcRbacRepository(jdbc, JsonMapper.builder().build());
        UUID staff = user();
        UUID admin = user();
        int opsStaff = jdbc.sql("SELECT r.id FROM identity.role r WHERE r.tenant_id = :t AND r.role_code = 'OPS_STAFF'")
                .param("t", staffTenant).query(Integer.class).single();
        int auditor = jdbc.sql("SELECT r.id FROM identity.role r WHERE r.tenant_id = :t AND r.role_code = 'AUDITOR'")
                .param("t", staffTenant).query(Integer.class).single();

        rbac.save(new UserRole(staff, opsStaff, Map.of(), AssignmentStatus.ACTIVE, T0, null, GrantSource.SSO_GROUP, T0));
        rbac.save(new UserRole(staff, auditor, Map.of(), AssignmentStatus.ACTIVE, T0, admin, GrantSource.ADMIN, T0));

        assertThat(rbac.find(staff, opsStaff).orElseThrow()).satisfies(r -> {
            assertThat(r.source()).isEqualTo(GrantSource.SSO_GROUP);
            assertThat(r.grantedBy()).isNull();
        });
        assertThat(rbac.find(staff, auditor).orElseThrow()).satisfies(r -> {
            assertThat(r.source()).isEqualTo(GrantSource.ADMIN);
            assertThat(r.grantedBy()).isEqualTo(admin);
        });
    }

    @Test
    void tim_vai_tro_cho_mfa_qua_han_theo_granted_at() {
        var rbac = new JdbcRbacRepository(jdbc, JsonMapper.builder().build());
        UUID staff = user();
        int sysAdmin = jdbc.sql("SELECT id FROM identity.role WHERE tenant_id = :t AND role_code = 'SYSTEM_ADMIN'")
                .param("t", staffTenant).query(Integer.class).single();
        rbac.save(new UserRole(staff, sysAdmin, Map.of(), AssignmentStatus.PENDING_MFA, null, UUID.randomUUID(),
                GrantSource.ADMIN, T0));

        assertThat(rbac.findByStatusBefore(AssignmentStatus.PENDING_MFA, T0.plusSeconds(1)))
                .anySatisfy(r -> assertThat(r.userId()).isEqualTo(staff));
        assertThat(rbac.findByStatusBefore(AssignmentStatus.PENDING_MFA, T0))
                .noneSatisfy(r -> assertThat(r.userId()).isEqualTo(staff));
        assertThat(rbac.findByUserAndStatus(staff, AssignmentStatus.PENDING_MFA)).singleElement()
                .satisfies(r -> assertThat(r.grantedAt()).isEqualTo(T0));
    }

    @Test
    void xac_thuc_lai_day_authenticated_at_chi_cho_phien_con_hieu_luc() {
        var sessions = new JdbcSessionRepository(jdbc);
        AuthSession active = newSession();
        sessions.save(active);
        // Phiên tạo trước migration (authenticated_at NULL) đọc ra bằng created_at.
        jdbc.sql("UPDATE identity.auth_session SET authenticated_at = NULL WHERE id = :id").param("id", active.id())
                .update();
        assertThat(sessions.findById(active.id()).orElseThrow().authenticatedAt()).isEqualTo(T0);

        assertThat(sessions.reauthenticate(active.id(), T0.plusSeconds(1800))).isTrue();
        AuthSession stored = sessions.findById(active.id()).orElseThrow();
        assertThat(stored.authenticatedAt()).isEqualTo(T0.plusSeconds(1800));
        assertThat(stored.lastActiveAt()).isEqualTo(T0.plusSeconds(1800));

        AuthSession revoked = newSession();
        revoked.revoke(T0.plusSeconds(10), "LOGOUT");
        sessions.save(revoked);
        assertThat(sessions.reauthenticate(revoked.id(), T0.plusSeconds(1800))).isFalse();
        assertThat(sessions.findById(revoked.id()).orElseThrow().authenticatedAt()).isEqualTo(T0);
    }

    @Test
    void scope_cua_phien_duoc_luu_va_doc_lai() {
        var sessions = new JdbcSessionRepository(jdbc);
        UUID sid = UUID.randomUUID();
        sessions.save(new AuthSession(sid, staffTenant, user(), "MOMO", null, List.of("fed"), 1, T0,
                T0.plusSeconds(3600), null, null, T0, T0, "booking:self"));

        assertThat(sessions.findById(sid).orElseThrow().scope()).isEqualTo("booking:self");
        assertThat(sessions.findById(newSessionSaved(sessions)).orElseThrow().scope()).isNull();
    }

    private UUID newSessionSaved(JdbcSessionRepository sessions) {
        AuthSession s = newSession();
        sessions.save(s);
        return s.id();
    }

    @Test
    void tra_cau_hinh_oidc_doi_tac_theo_kenh() {
        int customer = jdbc.sql("SELECT id FROM identity.tenant WHERE tenant_code = 'ticket-customer'")
                .query(Integer.class).single();
        jdbc.sql("""
                INSERT INTO identity.idp_config (tenant_id, provider_code, channel_code, client_id, issuer_url, scopes,
                                                 attribute_mapping)
                VALUES (:t, 'PARTNER_OIDC', 'MOMO', 'ticket-on-momo', 'https://oidc.momo.test/', '{openid,phone}',
                        '{"phone":"msisdn"}'::jsonb)
                """).param("t", customer).update();
        var federation = new vn.hsr.ticket.identity.federation.infrastructure.persistence.JdbcFederationRepository(
                jdbc, tools.jackson.databind.json.JsonMapper.builder().build());

        assertThat(federation.findPartnerIdp(customer, "MOMO")).get().satisfies(idp -> {
            assertThat(idp.channelCode()).isEqualTo("MOMO");
            assertThat(idp.clientId()).isEqualTo("ticket-on-momo");
            assertThat(idp.attributeMapping()).containsEntry("phone", "msisdn");
        });
        assertThat(federation.findPartnerIdp(customer, "GPBANK")).isEmpty();
        assertThat(federation.findIdp(customer, "PARTNER_OIDC")).isEmpty();
    }

    @Test
    void jdbc_role_doc_duoc_application() {
        var roles = new vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcRoleRepository(jdbc);
        var apps = new vn.hsr.ticket.identity.rbac.infrastructure.persistence.JdbcApplicationRepository(jdbc);

        assertThat(roles.findByCode(staffTenant, "NOTIFICATION_SUPPORT").orElseThrow().application())
                .isEqualTo("notification");
        assertThat(roles.findByCode(staffTenant, "SYSTEM_ADMIN").orElseThrow().application()).isEqualTo("identity");
        assertThat(apps.findByCode("file")).get().satisfies(a -> assertThat(a.active()).isTrue());
        assertThat(apps.findByCode("nope")).isEmpty();
        assertThat(apps.findAll()).extracting(vn.hsr.ticket.identity.rbac.domain.Application::code)
                .contains("identity", "ticket", "notification", "file");
    }

    private int roleId(String code) {
        return jdbc.sql("SELECT id FROM identity.role WHERE tenant_id = :t AND role_code = :c").param("t", staffTenant)
                .param("c", code).query(Integer.class).single();
    }

    @Test
    void lich_su_yeu_cau_va_vai_tro_chua_thu_hoi() {
        var repo = new JdbcRbacRepository(jdbc, JsonMapper.builder().build());
        UUID user = user();
        UUID other = user();
        UUID admin = user();
        int role = roleId("REFUND_APPROVER");
        var old = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(UUID.randomUUID(), user, role, admin,
                Map.of(), T0, "cũ");
        old.approve(other, T0.plusSeconds(60));
        var newer = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(UUID.randomUUID(), user, role, admin,
                Map.of(), T0.plusSeconds(1), null);
        newer.approve(other, T0.plusSeconds(120));
        var rejected = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(UUID.randomUUID(), other, role,
                admin, Map.of(), T0.plusSeconds(2), null);
        rejected.reject(user, T0.plusSeconds(30));
        var pending = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(UUID.randomUUID(), user, role, admin,
                Map.of(), T0.plusSeconds(3), "chờ");
        for (var q : List.of(old, newer, rejected, pending)) {
            repo.save(q);
        }
        var approvedStatus = vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest.Status.APPROVED;
        assertThat(repo.findRequests(staffTenant, approvedStatus, null, 0)).extracting(q -> q.id())
                .containsSubsequence(newer.id(), old.id());
        assertThat(repo.findRequests(staffTenant, approvedStatus, user, 1)).extracting(q -> q.id())
                .containsExactly(newer.id());
        assertThat(repo.findRequests(staffTenant, vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest.Status.PENDING,
                user, 0)).singleElement().satisfies(q -> assertThat(q.reason()).isEqualTo("chờ"));

        repo.save(new UserRole(user, roleId("OPS_STAFF"), Map.of(), AssignmentStatus.ACTIVE, null, admin,
                GrantSource.ADMIN, T0, "ca sáng"));
        repo.save(new UserRole(user, roleId("AUDITOR"), Map.of(), AssignmentStatus.REVOKED, null, admin,
                GrantSource.ADMIN, T0, null));
        repo.save(new UserRole(user, roleId("PRICING_MANAGER"), Map.of(), AssignmentStatus.PENDING_MFA, null, admin,
                GrantSource.ADMIN, T0, null));
        assertThat(repo.findNotRevokedByUser(user)).extracting(UserRole::roleId)
                .containsExactlyInAnyOrder(roleId("OPS_STAFF"), roleId("PRICING_MANAGER"));
        assertThat(repo.find(user, roleId("OPS_STAFF")).orElseThrow().grantReason()).isEqualTo("ca sáng");
        assertThat(repo.findActiveUserIds(java.util.Set.of(roleId("OPS_STAFF"), roleId("AUDITOR")))).contains(user);
        assertThat(repo.findActiveUserIds(java.util.Set.of(roleId("PRICING_MANAGER")))).doesNotContain(user);
        assertThat(repo.findActiveUserIds(java.util.Set.of())).isEmpty();
    }
}
