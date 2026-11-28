package vn.hsr.ticket.identity.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.session.api.OpenSessionCommand;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

/** API quản trị nhân viên (spec 2026-11-28): lý do cấp, duyệt chéo bật/tắt, đọc mở rộng, không tự khoá. */
class StaffAdminRbacTest {

    static final String STAFF = "STAFF";
    static final int STAFF_TENANT = 2;
    static final Role OPS_VIEWER = new Role(10, STAFF_TENANT, "OPS_VIEWER", false, List.of(), Set.of("ticket.trip.view"),
            "ticket");
    static final Role NOTIFICATION_ADMIN = new Role(11, STAFF_TENANT, "NOTIFICATION_ADMIN", true, List.of(),
            Set.of("notification.channel.manage"), "notification");
    static final Role GROUP_ROLE = new Role(12, STAFF_TENANT, "GROUP_ROLE", false, List.of(),
            Set.of("ticket.booking.view"), "ticket");

    final Wiring w = new Wiring();
    final UUID admin = staff();
    final UUID approver = staff();
    final UUID target = staff();

    StaffAdminRbacTest() {
        w.roleRepository.add(OPS_VIEWER).add(NOTIFICATION_ADMIN).add(GROUP_ROLE);
    }

    UUID staff() {
        return w.accounts.createFederatedAccount(STAFF).id();
    }

    void error(Runnable call, IdentityError expected) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(expected));
    }

    UserRole roleOf(UUID user, Role role) {
        return w.rbacRepository.find(user, role.id()).orElseThrow();
    }

    // ---- đọc mở rộng (spec 5.3, 5.4, 5.7)

    static final Role OLD_ROLE = new Role(13, STAFF_TENANT, "OLD_ROLE", false, List.of(), Set.of("ticket.trip.view"),
            "ticket");
    static final Role ARCHIVED_ROLE = new Role(14, STAFF_TENANT, "ARCHIVED_ROLE", false, List.of(),
            Set.of("ticket.trip.view"), "ticket", "Đã lưu trữ", "ARCHIVED", 3, null);

    UserRole saved(UUID user, Role role, AssignmentStatus status, GrantSource source, UUID by, String reason) {
        return w.rbacRepository.save(new UserRole(user, role.id(), Map.of("branchIds", List.of("HNI")), status, null,
                by, source, Instant.parse("2026-11-01T00:00:00Z"), reason));
    }

    @Test
    void roles_of_tra_moi_trang_thai_tru_revoked() {
        w.roleRepository.add(OLD_ROLE);
        saved(target, OPS_VIEWER, AssignmentStatus.ACTIVE, GrantSource.ADMIN, admin, "Ca sáng");
        saved(target, NOTIFICATION_ADMIN, AssignmentStatus.PENDING_MFA, GrantSource.ADMIN, approver, null);
        saved(target, GROUP_ROLE, AssignmentStatus.LOCKED, GrantSource.SSO_GROUP, null, null);
        saved(target, OLD_ROLE, AssignmentStatus.REVOKED, GrantSource.ADMIN, admin, null);

        var roles = w.rbac.rolesOf(target);

        assertThat(roles).extracting(r -> r.roleCode())
                .containsExactly("NOTIFICATION_ADMIN", "GROUP_ROLE", "OPS_VIEWER");
        var ops = roles.get(2);
        assertThat(ops.status()).isEqualTo("ACTIVE");
        assertThat(ops.application()).isEqualTo("ticket");
        assertThat(ops.grantSource()).isEqualTo("ADMIN");
        assertThat(ops.grantReason()).isEqualTo("Ca sáng");
        assertThat(ops.grantedByUserId()).isEqualTo(admin);
        assertThat(ops.scope()).containsEntry("branchIds", List.of("HNI"));
        assertThat(ops.nameVi()).isEqualTo("OPS_VIEWER");
        assertThat(roles.get(0).sensitive()).isTrue();
        assertThat(roles.get(1).grantedByUserId()).isNull();
    }

    RoleAssignmentRequestFixture requests() {
        return new RoleAssignmentRequestFixture();
    }

    /** 2 APPROVED, 1 REJECTED, 1 EXPIRED, 2 PENDING (một của người khác), thời điểm quyết định tăng dần. */
    final class RoleAssignmentRequestFixture {
        final UUID other = staff();
        final java.util.Map<String, UUID> ids = new java.util.LinkedHashMap<>();

        RoleAssignmentRequestFixture() {
            add("approved-old", target, "APPROVED", "2026-11-02T00:00:00Z");
            add("rejected", target, "REJECTED", "2026-11-03T00:00:00Z");
            add("approved-new", target, "APPROVED", "2026-11-05T00:00:00Z");
            add("expired", other, "EXPIRED", "2026-11-04T00:00:00Z");
            add("pending-1", target, "PENDING", null);
            add("pending-2", other, "PENDING", null);
        }

        void add(String name, UUID user, String status, String decidedAt) {
            UUID id = UUID.randomUUID();
            var q = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(id, user, NOTIFICATION_ADMIN.id(),
                    admin, Map.of(), Instant.parse("2026-11-01T00:00:00Z").plusSeconds(ids.size()), "lý do " + name);
            Instant at = decidedAt == null ? null : Instant.parse(decidedAt);
            switch (status) {
                case "APPROVED" -> q.approve(approver, at);
                case "REJECTED" -> q.reject(approver, at);
                case "EXPIRED" -> q.expire(at);
                default -> { }
            }
            w.rbacRepository.save(q);
            ids.put(name, id);
        }
    }

    @Test
    void lich_su_yeu_cau_theo_trang_thai_va_nguoi() {
        var f = requests();
        var approved = w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("APPROVED", null, null));
        assertThat(approved).extracting(q -> q.id()).containsExactly(f.ids.get("approved-new"), f.ids.get("approved-old"));
        var first = approved.get(0);
        assertThat(first.status()).isEqualTo("APPROVED");
        assertThat(first.approverId()).isEqualTo(approver);
        assertThat(first.decidedAt()).isEqualTo(Instant.parse("2026-11-05T00:00:00Z"));
        assertThat(first.reason()).isEqualTo("lý do approved-new");
        assertThat(first.roleNameVi()).isEqualTo("NOTIFICATION_ADMIN");
        assertThat(first.sensitive()).isTrue();
        assertThat(first.application()).isEqualTo("notification");

        assertThat(w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("EXPIRED", target, null)))
                .isEmpty();
        assertThat(w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("APPROVED", null, 1)))
                .extracting(q -> q.id()).containsExactly(f.ids.get("approved-new"));
        assertThat(w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("PENDING", null, 1)))
                .hasSize(2);
        assertThat(w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("PENDING", target, null)))
                .extracting(q -> q.id()).containsExactly(f.ids.get("pending-1"));
        assertThat(w.rbac.pendingRequests(STAFF)).extracting(q -> q.id())
                .containsExactly(f.ids.get("pending-1"), f.ids.get("pending-2"));
    }

    @Test
    void lich_su_limit_ngoai_mien_bi_tu_choi() {
        for (Integer limit : List.of(0, 501)) {
            error(() -> w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("APPROVED", null, limit)),
                    IdentityError.VALIDATION_FAILED);
        }
        error(() -> w.rbac.requests(STAFF, new vn.hsr.ticket.identity.rbac.api.RequestQuery("ABC", null, null)),
                IdentityError.VALIDATION_FAILED);
    }

    @Test
    void ma_tran_vai_tro_co_ten_va_mo_ta_quyen() {
        w.roleRepository.add(new Role(15, STAFF_TENANT, "NAMED", false, List.of(),
                Set.of("ticket.trip.view", "ticket.trip.manage"), "ticket", "Điều hành", "ACTIVE", 1, null));
        w.permissionRepository.put(new vn.hsr.ticket.identity.rbac.domain.Permission(1, "ticket.trip.view", "ticket",
                "Xem chuyến", null));
        var named = w.rbac.listRoles(STAFF).stream().filter(r -> r.code().equals("NAMED")).findFirst().orElseThrow();
        assertThat(named.nameVi()).isEqualTo("Điều hành");
        assertThat(named.permissionDescriptions()).containsEntry("ticket.trip.view", "Xem chuyến")
                .containsEntry("ticket.trip.manage", null).hasSize(2);
    }

    @Test
    void ma_tran_bo_vai_tro_luu_tru() {
        w.roleRepository.add(ARCHIVED_ROLE);
        assertThat(w.rbac.listRoles(STAFF)).extracting(r -> r.code()).doesNotContain("ARCHIVED_ROLE")
                .contains("OPS_VIEWER");
    }

    // ---- duyệt chéo bật/tắt (spec 5.11)

    void fourEyes(boolean on) {
        w.policyRepository.put(STAFF_TENANT, "roles:\n  fourEyesApproval: " + on + "\n");
    }

    void mfaSession(UUID user) {
        w.sessions.open(new OpenSessionCommand(user, STAFF_TENANT, "BO", null, List.of("fed", "mfa"), 2,
                java.time.Duration.ofHours(8)));
    }

    @Test
    void tat_duyet_cheo_vai_tro_nhay_cam_co_hieu_luc_ngay() {
        fourEyes(false);
        mfaSession(target);
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin));
        assertThat(outcome.active()).isTrue();
        assertThat(outcome.pendingRequestId()).isNull();
        assertThat(w.rbacRepository.requests).isEmpty();
        assertThat(roleOf(target, NOTIFICATION_ADMIN).status()).isEqualTo(AssignmentStatus.ACTIVE);
        assertThat(roleOf(target, NOTIFICATION_ADMIN).grantedBy()).isEqualTo(admin);
        assertThat(w.outbox.messages).anyMatch(m -> Topics.ROLE_ASSIGNED.equals(m.topic()));
    }

    @Test
    void tat_duyet_cheo_chua_mfa_vao_pending_mfa() {
        fourEyes(false);
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin, "Lý do"));
        assertThat(outcome.active()).isFalse();
        assertThat(outcome.pendingRequestId()).isNull();
        assertThat(w.rbacRepository.requests).isEmpty();
        assertThat(roleOf(target, NOTIFICATION_ADMIN).status()).isEqualTo(AssignmentStatus.PENDING_MFA);
        assertThat(roleOf(target, NOTIFICATION_ADMIN).grantReason()).isEqualTo("Lý do");
        assertThat(w.outbox.messages).noneMatch(m -> Topics.ROLE_ASSIGNED.equals(m.topic()));
    }

    @Test
    void bat_duyet_cheo_giu_hanh_vi_cu() {
        w.policyRepository.put(STAFF_TENANT, "session:\n  maxActivePerUser: 3\n");
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin));
        assertThat(outcome.pendingRequestId()).isNotNull();
        assertThat(w.rbacRepository.find(target, NOTIFICATION_ADMIN.id())).isEmpty();
    }

    @Test
    void yeu_cau_cu_van_duyet_duoc_khi_tat_co() {
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin));
        fourEyes(false);
        w.rbac.approve(outcome.pendingRequestId(), approver);
        assertThat(roleOf(target, NOTIFICATION_ADMIN).status()).isEqualTo(AssignmentStatus.PENDING_MFA);
    }

    // ---- không tự khoá (spec 5.14)

    static final Role USER_ADMIN = new Role(30, STAFF_TENANT, "USER_ADMIN", false, List.of(),
            Set.of("identity.user.manage"), "identity");

    UUID manager() {
        UUID id = staff();
        w.rbacRepository.save(new UserRole(id, USER_ADMIN.id(), Map.of(), AssignmentStatus.ACTIVE, null, null,
                GrantSource.ADMIN, Instant.EPOCH));
        return id;
    }

    @Test
    void thu_hoi_nguoi_quan_tri_cuoi_cung_bi_chan() {
        w.roleRepository.add(USER_ADMIN);
        UUID only = manager();
        error(() -> w.rbac.revoke(STAFF, only, "USER_ADMIN", only), IdentityError.IN_USE);
        assertThat(roleOf(only, USER_ADMIN).status()).isEqualTo(AssignmentStatus.ACTIVE);
        error(() -> w.rbac.ensureNotLastManager(STAFF, only), IdentityError.IN_USE);
    }

    @Test
    void thu_hoi_khi_con_quan_tri_khac_duoc() {
        w.roleRepository.add(USER_ADMIN);
        UUID a = manager();
        manager();
        w.rbac.revoke(STAFF, a, "USER_ADMIN", a);
        assertThat(roleOf(a, USER_ADMIN).status()).isEqualTo(AssignmentStatus.REVOKED);
    }

    @Test
    void quan_tri_khac_bi_vo_hieu_khong_tinh() {
        w.roleRepository.add(USER_ADMIN);
        UUID a = manager();
        UUID b = manager();
        w.accounts.disable(b, "NGHI", a);
        error(() -> w.rbac.ensureNotLastManager(STAFF, a), IdentityError.IN_USE);
        w.rbac.ensureNotLastManager(STAFF, b);
    }

    @Test
    void thu_hoi_vai_tro_khong_mang_user_manage_khong_kiem() {
        w.roleRepository.add(USER_ADMIN);
        w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin));
        w.rbac.revoke(STAFF, target, "OPS_VIEWER", admin);
        assertThat(roleOf(target, OPS_VIEWER).status()).isEqualTo(AssignmentStatus.REVOKED);
    }

    // ---- sửa sau review

    static final Role SYSTEM_ADMIN = new Role(31, STAFF_TENANT, "SYSTEM_ADMIN", true, List.of(),
            Set.of("identity.user.manage", "identity.role.approve", "identity.role.manage"), "identity");

    @Test
    void user_admin_tu_gan_system_admin_van_can_duyet_khi_tat_duyet_cheo() {
        w.roleRepository.add(USER_ADMIN).add(SYSTEM_ADMIN);
        fourEyes(false);
        UUID self = manager();
        mfaSession(self);
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, self, "SYSTEM_ADMIN", Map.of(), self));
        assertThat(outcome.active()).isFalse();
        assertThat(outcome.pendingRequestId()).isNotNull();
        assertThat(w.rbacRepository.find(self, SYSTEM_ADMIN.id())).isEmpty();
    }

    @Test
    void tu_gan_vai_tro_nhay_cam_khi_tat_duyet_cheo_bi_chan() {
        fourEyes(false);
        mfaSession(admin);
        error(() -> w.rbac.assign(new AssignRoleCommand(STAFF, admin, "NOTIFICATION_ADMIN", Map.of(), admin)),
                IdentityError.FORBIDDEN);
        assertThat(w.rbacRepository.find(admin, NOTIFICATION_ADMIN.id())).isEmpty();
    }

    @Test
    void gan_lai_vai_tro_nhay_cam_dang_active_khong_ha_cap() {
        fourEyes(false);
        saved(target, NOTIFICATION_ADMIN, AssignmentStatus.ACTIVE, GrantSource.ADMIN, admin, "cũ");
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin, "mới"));
        assertThat(outcome.active()).isTrue();
        assertThat(roleOf(target, NOTIFICATION_ADMIN).status()).isEqualTo(AssignmentStatus.ACTIVE);
        assertThat(roleOf(target, NOTIFICATION_ADMIN).grantReason()).isEqualTo("mới");
    }

    @Test
    void lich_su_limit_ap_sau_loc_app() {
        w.roleRepository.add(OPS_VIEWER);
        var sensOps = new Role(32, STAFF_TENANT, "SENS_OPS", true, List.of(), Set.of("ticket.trip.view"), "ticket");
        w.roleRepository.add(sensOps);
        var old = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(UUID.randomUUID(), target,
                NOTIFICATION_ADMIN.id(), admin, Map.of(), Instant.parse("2026-11-01T00:00:00Z"));
        old.approve(approver, Instant.parse("2026-11-02T00:00:00Z"));
        w.rbacRepository.save(old);
        for (int i = 0; i < 3; i++) {
            var q = new vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest(UUID.randomUUID(), target, sensOps.id(),
                    admin, Map.of(), Instant.parse("2026-11-03T00:00:00Z"));
            q.approve(approver, Instant.parse("2026-11-04T00:00:00Z").plusSeconds(i));
            w.rbacRepository.save(q);
        }
        var notificationOnly = w.rbac.requests(STAFF,
                new vn.hsr.ticket.identity.rbac.api.RequestQuery("APPROVED", null, 1, Set.of("notification")));
        assertThat(notificationOnly).extracting(q -> q.id()).containsExactly(old.id());
    }

    @Test
    void thu_hoi_mot_trong_hai_vai_tro_quan_tri_cua_nguoi_cuoi_cung_duoc() {
        w.roleRepository.add(USER_ADMIN).add(SYSTEM_ADMIN);
        UUID only = manager();
        w.rbacRepository.save(new UserRole(only, SYSTEM_ADMIN.id(), Map.of(), AssignmentStatus.ACTIVE, null, null,
                GrantSource.ADMIN, Instant.EPOCH));
        w.rbac.revoke(STAFF, only, "USER_ADMIN", only);
        assertThat(roleOf(only, USER_ADMIN).status()).isEqualTo(AssignmentStatus.REVOKED);
        error(() -> w.rbac.revoke(STAFF, only, "SYSTEM_ADMIN", only), IdentityError.IN_USE);
    }

    // ---- lý do gán (spec 5.6)

    @Test
    void gan_vai_tro_thuong_luu_ly_do() {
        w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin, "  Phụ trách SMS "));
        assertThat(roleOf(target, OPS_VIEWER).grantReason()).isEqualTo("Phụ trách SMS");
    }

    @Test
    void gan_vai_tro_nhay_cam_luu_ly_do_vao_yeu_cau_va_khi_duyet() {
        var outcome = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin,
                "Kênh SMS"));
        assertThat(w.rbacRepository.findRequest(outcome.pendingRequestId()).orElseThrow().reason())
                .isEqualTo("Kênh SMS");
        w.rbac.approve(outcome.pendingRequestId(), approver);
        // target chưa có phiên MFA nên vào PENDING_MFA, lý do vẫn được giữ.
        assertThat(roleOf(target, NOTIFICATION_ADMIN).status()).isEqualTo(AssignmentStatus.PENDING_MFA);
        assertThat(roleOf(target, NOTIFICATION_ADMIN).grantReason()).isEqualTo("Kênh SMS");
        w.rbac.activatePendingMfa(target);
        assertThat(roleOf(target, NOTIFICATION_ADMIN).grantReason()).isEqualTo("Kênh SMS");
    }

    @Test
    void gan_lai_khong_ly_do_xoa_ly_do_cu() {
        w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin, "Lần đầu"));
        w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin, "   "));
        assertThat(roleOf(target, OPS_VIEWER).grantReason()).isNull();
    }

    @Test
    void dong_bo_group_ghi_ly_do_null() {
        w.rbac.syncGroupRoles(STAFF, target, Set.of("GROUP_ROLE"));
        assertThat(roleOf(target, GROUP_ROLE).grantReason()).isNull();
        assertThat(roleOf(target, GROUP_ROLE).source()).isEqualTo(GrantSource.SSO_GROUP);
    }

    @Test
    void ly_do_qua_500_ky_tu_bi_tu_choi() {
        error(() -> w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin, "x".repeat(501))),
                IdentityError.VALIDATION_FAILED);
        w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin, "x".repeat(500)));
    }

    @Test
    void su_kien_gan_vai_tro_khong_mang_ly_do() {
        w.rbac.assign(new AssignRoleCommand(STAFF, target, "OPS_VIEWER", Map.of(), admin, "Bí mật"));
        assertThat(w.outbox.messages).filteredOn(m -> Topics.ROLE_ASSIGNED.equals(m.topic()))
                .allSatisfy(m -> assertThat(String.valueOf(m.payload())).doesNotContain("Bí mật"));
    }
}
