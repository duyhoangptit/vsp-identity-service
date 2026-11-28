package vn.hsr.ticket.identity.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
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
}
