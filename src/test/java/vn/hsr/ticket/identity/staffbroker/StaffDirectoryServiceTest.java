package vn.hsr.ticket.identity.staffbroker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.ArrayList;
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
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.api.StaffDirectoryApi;
import vn.hsr.ticket.identity.staffbroker.application.StaffDirectoryService;
import vn.hsr.ticket.identity.staffbroker.domain.StaffProfile;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

/** Chi tiết và lọc danh bạ nhân viên (spec 5.3, 5.9) trên rbac, account, federation thật trong bộ nhớ. */
class StaffDirectoryServiceTest {

    static final String STAFF = "STAFF";
    static final int STAFF_TENANT = 2;
    static final Role OPS = new Role(20, STAFF_TENANT, "OPS_STAFF", false, List.of(), Set.of("ticket.trip.view"), "ticket",
            "Nhân viên điều hành", "ACTIVE", 0, null);
    static final Role NOTI = new Role(21, STAFF_TENANT, "NOTIFICATION_ADMIN", true, List.of(),
            Set.of("notification.channel.manage"), "notification");
    static final Role GROUP = new Role(22, STAFF_TENANT, "GROUP_ROLE", false, List.of(), Set.of("ticket.booking.view"),
            "ticket");
    static final Role OLD = new Role(23, STAFF_TENANT, "OLD_ROLE", false, List.of(), Set.of("ticket.booking.view"),
            "ticket");

    final Wiring w = new Wiring();
    final List<StaffProfile> profiles = new ArrayList<>();
    final Fakes.MemoryStaffRefs refs = new Fakes.MemoryStaffRefs();
    final StaffDirectoryService directory;

    StaffDirectoryServiceTest() {
        w.roleRepository.add(OPS).add(NOTI).add(GROUP).add(OLD);
        directory = new StaffDirectoryService(STAFF, new Fakes.MemoryStaffProfiles(profiles), w.accounts, w.rbac,
                w.federation, new Fakes.HmacCipher(), refs, w.outbox, w.uow, w.clock);
    }

    UUID staff(String code, String name) {
        UUID id = w.accounts.createFederatedAccount(STAFF).id();
        if (code != null) {
            profiles.add(new StaffProfile(id, code, name.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    name.toLowerCase(), 1, "OPS"));
            refs.put(id, code, name);
        }
        return id;
    }

    void role(UUID user, Role role, AssignmentStatus status, GrantSource source, UUID by, String reason) {
        w.rbacRepository.save(new UserRole(user, role.id(), Map.of(), status, null, by, source,
                Instant.parse("2026-11-01T00:00:00Z"), reason));
    }

    @Test
    void chi_tiet_day_du_truong() {
        UUID admin = staff("NV002", "Trần B");
        UUID target = staff("NV001", "Nguyễn Văn A");
        w.accounts.recordLogin(target);
        w.federation.link(STAFF, target, "AUTHENTIK", "https://sso", "sub-1");
        role(target, OPS, AssignmentStatus.ACTIVE, GrantSource.ADMIN, admin, "Ca sáng");
        role(target, NOTI, AssignmentStatus.PENDING_MFA, GrantSource.ADMIN, admin, null);
        role(target, GROUP, AssignmentStatus.LOCKED, GrantSource.SSO_GROUP, null, null);
        role(target, OLD, AssignmentStatus.REVOKED, GrantSource.ADMIN, admin, null);
        var pending = w.rbac.assign(new AssignRoleCommand(STAFF, target, "NOTIFICATION_ADMIN", Map.of(), admin, "SMS"));

        var d = directory.detail(target);

        assertThat(d.userId()).isEqualTo(target);
        assertThat(d.employeeCode()).isEqualTo("NV001");
        assertThat(d.displayName()).isEqualTo("Nguyễn Văn A");
        assertThat(d.departmentCode()).isEqualTo("OPS");
        assertThat(d.status()).isEqualTo("ACTIVE");
        assertThat(d.lastLoginAt()).isNotNull();
        assertThat(d.createdAt()).isNotNull();
        assertThat(d.ssoLinked()).isTrue();
        assertThat(d.roles()).extracting(StaffDirectoryApi.StaffRoleView::roleCode)
                .containsExactly("NOTIFICATION_ADMIN", "GROUP_ROLE", "OPS_STAFF");
        var ops = d.roles().get(2);
        assertThat(ops.nameVi()).isEqualTo("Nhân viên điều hành");
        assertThat(ops.grantReason()).isEqualTo("Ca sáng");
        assertThat(ops.grantedBy().displayName()).isEqualTo("Trần B");
        assertThat(d.pendingRequests()).singleElement()
                .satisfies(q -> assertThat(q.id()).isEqualTo(pending.pendingRequestId()));
        assertThat(d.toString()).doesNotContain("Nguyễn");
    }

    @Test
    void chi_tiet_vo_hieu_tra_ly_do() {
        UUID admin = staff("NV002", "Trần B");
        UUID target = staff("NV001", "A");
        w.accounts.disable(target, "NGHI_VIEC", admin);
        var d = directory.detail(target);
        assertThat(d.status()).isEqualTo("DISABLED");
        assertThat(d.disabledReason()).isEqualTo("NGHI_VIEC");
    }

    @Test
    void chi_tiet_khong_co_ho_so_tra_truong_null() {
        UUID target = staff(null, null);
        var d = directory.detail(target);
        assertThat(d.employeeCode()).isNull();
        assertThat(d.displayName()).isNull();
        assertThat(d.departmentCode()).isNull();
        assertThat(d.status()).isEqualTo("ACTIVE");
    }

    @Test
    void chi_tiet_vai_tro_sso_group_khong_co_nguoi_cap() {
        UUID target = staff("NV001", "A");
        role(target, GROUP, AssignmentStatus.ACTIVE, GrantSource.SSO_GROUP, null, null);
        assertThat(directory.detail(target).roles()).singleElement()
                .satisfies(r -> assertThat(r.grantedBy()).isNull());
    }

    @Test
    void chi_tiet_tai_khoan_khong_ton_tai() {
        assertThatThrownBy(() -> directory.detail(UUID.randomUUID())).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.NOT_FOUND));
    }

    // ---- lọc danh bạ (spec 5.9)

    StaffDirectoryApi.StaffFilter filter(String status, String roleCode, String app, Boolean sso) {
        return new StaffDirectoryApi.StaffFilter(status, roleCode, app, sso);
    }

    List<String> codes(String q, StaffDirectoryApi.StaffFilter f) {
        return directory.search(q, f, 0, 50).items().stream().map(StaffDirectoryApi.StaffSummary::employeeCode).toList();
    }

    @Test
    void loc_theo_trang_thai_vai_tro_app_va_sso() {
        UUID admin = staff("NV000", "quan tri");
        UUID a = staff("NV001", "an van");
        UUID b = staff("NV002", "binh van");
        UUID c = staff("NV003", "cuong");
        role(a, OPS, AssignmentStatus.ACTIVE, GrantSource.ADMIN, admin, null);
        role(b, OPS, AssignmentStatus.PENDING_MFA, GrantSource.ADMIN, admin, null);
        role(b, NOTI, AssignmentStatus.ACTIVE, GrantSource.ADMIN, admin, null);
        w.accounts.disable(c, "NGHI", admin);
        w.federation.link(STAFF, a, "AUTHENTIK", "https://sso", "sub-a");

        assertThat(codes(null, filter("DISABLED", null, null, null))).containsExactly("NV003");
        assertThat(codes(null, filter(null, "OPS_STAFF", null, null))).containsExactly("NV001");
        assertThat(codes(null, filter(null, null, "notification", null))).containsExactly("NV002");
        assertThat(codes(null, filter(null, null, "ticket", null))).containsExactly("NV001");
        assertThat(codes(null, filter(null, null, null, true))).containsExactly("NV001");
        assertThat(codes(null, filter(null, null, null, false))).containsExactlyInAnyOrder("NV000", "NV002", "NV003");
        assertThat(codes("van", filter("ACTIVE", null, null, false))).containsExactly("NV002");
        var page = directory.search(null, filter("ACTIVE", null, null, null), 0, 2);
        assertThat(page.total()).isEqualTo(3);
        assertThat(page.items()).hasSize(2);
    }

    @Test
    void loc_tap_rong_tra_trang_rong() {
        staff("NV001", "an");
        var page = directory.search(null, filter(null, "KHONG_CO", null, null), 0, 20);
        assertThat(page.items()).isEmpty();
        assertThat(page.total()).isZero();
    }

    @Test
    void trang_thai_la_bi_tu_choi() {
        assertThatThrownBy(() -> directory.search(null, filter("DELETED", null, null, null), 0, 20))
                .isInstanceOfSatisfying(DomainException.class,
                        e -> assertThat(e.error()).isEqualTo(IdentityError.VALIDATION_FAILED));
    }
}
