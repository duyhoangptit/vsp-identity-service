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
