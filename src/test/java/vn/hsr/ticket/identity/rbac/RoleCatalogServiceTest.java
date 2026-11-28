package vn.hsr.ticket.identity.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.Map;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.api.RoleChangedPayload;
import vn.hsr.ticket.identity.rbac.api.RoleDetailView;
import vn.hsr.ticket.identity.rbac.api.RoleDraft;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.rbac.api.PermissionChangedPayload;
import vn.hsr.ticket.identity.rbac.api.PermissionView;
import vn.hsr.ticket.identity.rbac.domain.Permission;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.support.Wiring;

/** Danh mục mã quyền và vai trò quản lý qua API (spec 5.12, 5.13). */
class RoleCatalogServiceTest {

    static final String STAFF = "STAFF";
    static final int STAFF_TENANT = 2;

    final Wiring w = new Wiring();
    final UUID admin = UUID.randomUUID();

    RoleCatalogServiceTest() {
        w.permissionRepository.put(new Permission(1, "ticket.trip.view", "ticket", "Xem chuyến", null));
        w.permissionRepository.put(new Permission(2, "ticket.trip.manage", "ticket", "Sửa chuyến", null));
        w.permissionRepository.put(new Permission(3, "identity.user.manage", "identity", "Quản lý người dùng", null));
        w.permissionRepository.put(new Permission(4, "notification.channel.manage", "notification", "Kênh", null));
        w.roleRepository.add(new Role(1, STAFF_TENANT, "OPS", false, List.of(), Set.of("ticket.trip.view"), "ticket"));
    }

    static void error(Runnable call, IdentityError expected) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(expected));
    }

    // ---- mã quyền (5.12)

    @Test
    void danh_muc_ma_quyen_dem_vai_tro_va_loc_app() {
        var all = w.roleCatalog.permissions(null);
        assertThat(all).extracting(PermissionView::code).containsExactly("identity.user.manage",
                "notification.channel.manage", "ticket.trip.manage", "ticket.trip.view");
        assertThat(all.get(3).roleCount()).isEqualTo(1);
        assertThat(all.get(2).roleCount()).isZero();
        assertThat(all.get(0).editable()).isFalse();
        assertThat(all.get(3).editable()).isTrue();
        assertThat(w.roleCatalog.permissions("ticket")).hasSize(2);
    }

    @Test
    void them_ma_quyen_hop_le_phat_su_kien() {
        var created = w.roleCatalog.createPermission("ticket.report.export", "  Xuất báo cáo ", admin);
        assertThat(created).isEqualTo(new PermissionView("ticket.report.export", "ticket", "Xuất báo cáo", 0, true));
        assertThat(w.permissionRepository.findByCode("ticket.report.export")).isPresent();
        assertThat(w.outbox.messages).filteredOn(m -> Topics.PERMISSION_CHANGED.equals(m.topic())).singleElement()
                .satisfies(m -> {
                    var p = (PermissionChangedPayload) m.payload();
                    assertThat(p.permissionCode()).isEqualTo("ticket.report.export");
                    assertThat(p.application()).isEqualTo("ticket");
                    assertThat(p.change()).isEqualTo("CREATED");
                    assertThat(p.changedBy()).isEqualTo(admin);
                });
    }

    @Test
    void them_ma_sai_dinh_dang_app_la_hoac_identity_bi_tu_choi() {
        for (String code : List.of("Ticket.trip.view", "ticket.trip", "ticket..view", "abc.x.y", "identity.foo.bar",
                "ticket." + "a".repeat(60) + ".view")) {
            error(() -> w.roleCatalog.createPermission(code, "Mô tả", admin), IdentityError.VALIDATION_FAILED);
        }
        error(() -> w.roleCatalog.createPermission("ticket.trip.export", " ", admin), IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createPermission("ticket.trip.export", "x".repeat(256), admin),
                IdentityError.VALIDATION_FAILED);
    }

    @Test
    void them_ma_trung() {
        error(() -> w.roleCatalog.createPermission("ticket.trip.view", "Trùng", admin), IdentityError.IDENTIFIER_EXISTS);
    }

    @Test
    void sua_mo_ta() {
        var updated = w.roleCatalog.updatePermission("ticket.trip.view", "Xem lịch chạy", admin);
        assertThat(updated.descriptionVi()).isEqualTo("Xem lịch chạy");
        assertThat(w.permissionRepository.findByCode("ticket.trip.view").orElseThrow().descriptionVi())
                .isEqualTo("Xem lịch chạy");
        assertThat(w.outbox.messages).anyMatch(m -> Topics.PERMISSION_CHANGED.equals(m.topic())
                && "UPDATED".equals(((PermissionChangedPayload) m.payload()).change()));
        error(() -> w.roleCatalog.updatePermission("ticket.khong.co", "x", admin), IdentityError.NOT_FOUND);
    }

    @Test
    void sua_xoa_ma_identity_bi_chan() {
        error(() -> w.roleCatalog.updatePermission("identity.user.manage", "x", admin), IdentityError.FORBIDDEN);
        error(() -> w.roleCatalog.deletePermission("identity.user.manage", admin), IdentityError.FORBIDDEN);
    }

    @Test
    void xoa_ma_dang_dung_bi_chan_va_xoa_ma_chua_dung() {
        error(() -> w.roleCatalog.deletePermission("ticket.trip.view", admin), IdentityError.IN_USE);
        w.roleCatalog.deletePermission("ticket.trip.manage", admin);
        assertThat(w.permissionRepository.findByCode("ticket.trip.manage")).isEmpty();
        assertThat(w.outbox.messages).anyMatch(m -> Topics.PERMISSION_CHANGED.equals(m.topic())
                && "DELETED".equals(((PermissionChangedPayload) m.payload()).change()));
        error(() -> w.roleCatalog.deletePermission("ticket.trip.manage", admin), IdentityError.NOT_FOUND);
    }

    // ---- vai trò (5.13)

    static RoleDraft draft(String name, boolean sensitive, List<String> keys, String... permissions) {
        return new RoleDraft(name, sensitive, keys, Set.of(permissions));
    }

    RoleChangedPayload lastRoleEvent() {
        return w.outbox.messages.stream().filter(m -> Topics.ROLE_CHANGED.equals(m.topic()))
                .map(m -> (RoleChangedPayload) m.payload()).reduce((a, b) -> b).orElseThrow();
    }

    UUID holder(String roleCode, AssignmentStatus status) {
        UUID user = w.accounts.createFederatedAccount(STAFF).id();
        int roleId = w.roleRepository.findByCode(STAFF_TENANT, roleCode).orElseThrow().id();
        w.rbacRepository.save(new UserRole(user, roleId, Map.of(), status, null, admin, GrantSource.ADMIN, Instant.EPOCH));
        return user;
    }

    @Test
    void tao_vai_tro_phat_su_kien_created() {
        RoleDetailView created = w.roleCatalog.createRole(STAFF, "TRIP_EDITOR", "ticket",
                draft(" Sửa chuyến ", false, List.of("branchIds"), "ticket.trip.view", "ticket.trip.manage"), admin);
        assertThat(created.code()).isEqualTo("TRIP_EDITOR");
        assertThat(created.nameVi()).isEqualTo("Sửa chuyến");
        assertThat(created.application()).isEqualTo("ticket");
        assertThat(created.status()).isEqualTo("ACTIVE");
        assertThat(created.holderCount()).isZero();
        assertThat(created.editable()).isTrue();
        assertThat(created.requiredScopeKeys()).containsExactly("branchIds");
        assertThat(created.permissions()).containsEntry("ticket.trip.view", "Xem chuyến").hasSize(2);
        var e = lastRoleEvent();
        assertThat(e.change()).isEqualTo("CREATED");
        assertThat(e.permissionsAdded()).containsExactly("ticket.trip.manage", "ticket.trip.view");
        assertThat(e.permissionsRemoved()).isEmpty();
        assertThat(e.changedBy()).isEqualTo(admin);
        // vai trò nháp không quyền vẫn tạo được
        assertThat(w.roleCatalog.createRole(STAFF, "DRAFT_ROLE", "ticket", draft("Nháp", false, List.of()), admin)
                .permissions()).isEmpty();
        error(() -> w.roleCatalog.createRole(STAFF, "TRIP_EDITOR", "ticket", draft("Trùng", false, List.of()), admin),
                IdentityError.IDENTIFIER_EXISTS);
    }

    @Test
    void tao_vai_tro_du_lieu_sai_bi_tu_choi() {
        error(() -> w.roleCatalog.createRole(STAFF, "X", "ticket", draft("A", false, List.of()), admin),
                IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "lower_case", "ticket", draft("A", false, List.of()), admin),
                IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "ticket", draft(" ", false, List.of()), admin),
                IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "nope", draft("A", false, List.of()), admin),
                IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "ticket",
                draft("A", false, List.of(), "notification.channel.manage"), admin), IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "ticket",
                draft("A", false, List.of(), "ticket.khong.co"), admin), IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "ticket",
                draft("A", false, List.of("applications")), admin), IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "ticket",
                draft("A", false, List.of("Bad-Key")), admin), IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.createRole(STAFF, "NEW_ROLE", "ticket",
                draft("A", false, List.of("branchIds", "branchIds")), admin), IdentityError.VALIDATION_FAILED);
    }

    @Test
    void tao_vai_tro_thuoc_identity_bi_chan() {
        error(() -> w.roleCatalog.createRole(STAFF, "SUPER", "identity",
                draft("Siêu", false, List.of(), "identity.user.manage"), admin), IdentityError.VALIDATION_FAILED);
    }

    @Test
    void sua_vai_tro_doi_quyen_phat_added_removed() {
        RoleDetailView updated = w.roleCatalog.updateRole(STAFF, "OPS",
                draft("Điều hành", true, List.of(), "ticket.trip.manage"), 0, admin);
        assertThat(updated.nameVi()).isEqualTo("Điều hành");
        assertThat(updated.sensitive()).isTrue();
        assertThat(updated.version()).isEqualTo(1);
        assertThat(updated.permissions()).containsOnlyKeys("ticket.trip.manage");
        var e = lastRoleEvent();
        assertThat(e.change()).isEqualTo("UPDATED");
        assertThat(e.permissionsAdded()).containsExactly("ticket.trip.manage");
        assertThat(e.permissionsRemoved()).containsExactly("ticket.trip.view");
        assertThat(e.sensitive()).isTrue();
    }

    @Test
    void sua_vai_tro_version_cu_bi_tu_choi() {
        w.roleCatalog.updateRole(STAFF, "OPS", draft("Lần 1", false, List.of(), "ticket.trip.view"), 0, admin);
        error(() -> w.roleCatalog.updateRole(STAFF, "OPS", draft("Lần 2", false, List.of(), "ticket.trip.view"), 0, admin),
                IdentityError.VERSION_CONFLICT);
        assertThat(w.roleCatalog.role(STAFF, "OPS").nameVi()).isEqualTo("Lần 1");
    }

    @Test
    void doi_khoa_pham_vi_khi_con_nguoi_giu_bi_chan() {
        holder("OPS", AssignmentStatus.PENDING_MFA);
        error(() -> w.roleCatalog.updateRole(STAFF, "OPS", draft("OPS", false, List.of("branchIds"), "ticket.trip.view"),
                0, admin), IdentityError.IN_USE);
        assertThat(w.roleCatalog.role(STAFF, "OPS").holderCount()).isEqualTo(1);
    }

    @Test
    void sua_vai_tro_identity_hoac_luu_tru_bi_chan() {
        w.roleRepository.add(new Role(2, STAFF_TENANT, "USER_ADMIN", false, List.of(), Set.of("identity.user.manage"),
                "identity"));
        error(() -> w.roleCatalog.updateRole(STAFF, "USER_ADMIN", draft("X", false, List.of(), "identity.user.manage"),
                0, admin), IdentityError.FORBIDDEN);
        error(() -> w.roleCatalog.archiveRole(STAFF, "USER_ADMIN", admin), IdentityError.FORBIDDEN);
        assertThat(w.roleCatalog.role(STAFF, "USER_ADMIN").editable()).isFalse();
        w.roleCatalog.archiveRole(STAFF, "OPS", admin);
        error(() -> w.roleCatalog.updateRole(STAFF, "OPS", draft("X", false, List.of(), "ticket.trip.view"), 1, admin),
                IdentityError.VALIDATION_FAILED);
        error(() -> w.roleCatalog.updateRole(STAFF, "NOPE", draft("X", false, List.of()), 0, admin),
                IdentityError.NOT_FOUND);
    }

    @Test
    void luu_tru_khi_con_nguoi_giu_yeu_cau_hoac_group_bi_chan() {
        UUID user = holder("OPS", AssignmentStatus.ACTIVE);
        error(() -> w.roleCatalog.archiveRole(STAFF, "OPS", admin), IdentityError.IN_USE);
        // người giữ đã thu hồi không tính
        w.rbacRepository.find(user, 1).orElseThrow().revoke();
        holder("OPS", AssignmentStatus.REVOKED);

        w.roleRepository.add(new Role(3, STAFF_TENANT, "SENS", true, List.of(), Set.of("ticket.trip.view"), "ticket"));
        w.rbac.assign(new AssignRoleCommand(STAFF, w.accounts.createFederatedAccount(STAFF).id(), "SENS", Map.of(), admin));
        error(() -> w.roleCatalog.archiveRole(STAFF, "SENS", admin), IdentityError.IN_USE);

        w.mappedRoleIds.add(1);
        error(() -> w.roleCatalog.archiveRole(STAFF, "OPS", admin), IdentityError.IN_USE);
        w.mappedRoleIds.clear();
        w.roleCatalog.archiveRole(STAFF, "OPS", admin);
        assertThat(lastRoleEvent().change()).isEqualTo("ARCHIVED");
        assertThat(w.roleCatalog.roles(STAFF, null, false)).extracting(RoleDetailView::code).doesNotContain("OPS");
        assertThat(w.roleCatalog.roles(STAFF, null, true)).extracting(RoleDetailView::code).contains("OPS");
    }

    @Test
    void luu_tru_roi_khong_gan_duoc() {
        w.roleCatalog.archiveRole(STAFF, "OPS", admin);
        error(() -> w.rbac.assign(new AssignRoleCommand(STAFF, w.accounts.createFederatedAccount(STAFF).id(), "OPS",
                Map.of(), admin)), IdentityError.VALIDATION_FAILED);
        assertThat(w.rbac.listRoles(STAFF)).extracting(r -> r.code()).doesNotContain("OPS");
    }

    @Test
    void doi_quyen_co_hieu_luc_ngay_voi_nguoi_giu() {
        UUID user = holder("OPS", AssignmentStatus.ACTIVE);
        assertThat(w.rbac.permissionsOf(user)).containsExactly("ticket.trip.view");
        w.roleCatalog.updateRole(STAFF, "OPS", draft("OPS", false, List.of(), "ticket.trip.view", "ticket.trip.manage"),
                0, admin);
        assertThat(w.rbac.permissionsOf(user)).containsExactlyInAnyOrder("ticket.trip.view", "ticket.trip.manage");
    }

    @Test
    void danh_sach_vai_tro_loc_app() {
        w.roleRepository.add(new Role(4, STAFF_TENANT, "NOTI", false, List.of(), Set.of("notification.channel.manage"),
                "notification"));
        assertThat(w.roleCatalog.roles(STAFF, "notification", false)).extracting(RoleDetailView::code)
                .containsExactly("NOTI");
        assertThat(w.roleCatalog.roles(STAFF, null, false)).extracting(RoleDetailView::code)
                .containsExactly("NOTI", "OPS");
        error(() -> w.roleCatalog.role(STAFF, "NOPE"), IdentityError.NOT_FOUND);
    }
}
