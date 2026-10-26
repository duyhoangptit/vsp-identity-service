package vn.hsr.ticket.identity.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.auth.api.RegisterCommand;
import vn.hsr.ticket.identity.auth.api.RequestOtpCommand;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.application.RbacService;
import vn.hsr.ticket.identity.rbac.domain.RbacRepository;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.support.Wiring;

class RbacServiceTest {

    private static final Role COUNTER = new Role(1, 1, "COUNTER", false, List.of("branchId"), Set.of("ticket.sell"));
    private static final Role ADMIN = new Role(2, 1, "SYSTEM_ADMIN", true, List.of(),
            Set.of("identity.user.manage", "identity.role.approve"));

    private final Wiring w = new Wiring();
    private static final Role OPS_VIEWER = new Role(3, 1, "OPS_VIEWER", false, List.of(), Set.of("trip.view"));
    private static final Role REPORT_VIEWER = new Role(4, 1, "REPORT_VIEWER", false, List.of(),
            Set.of("report.sales.view"));
    private final Map<Integer, Role> roleById = Map.of(1, COUNTER, 2, ADMIN, 3, OPS_VIEWER, 4, REPORT_VIEWER);
    private final Map<UUID, RoleAssignmentRequest> requests = new HashMap<>();
    private final List<UserRole> userRoles = new ArrayList<>();
    private final RbacService rbac;
    private final UUID admin1 = UUID.randomUUID();
    private final UUID admin2 = UUID.randomUUID();

    RbacServiceTest() {
        RoleRepository roles = new RoleRepository() {
            public Optional<Role> findByCode(int t, String c) {
                return roleById.values().stream().filter(r -> r.code().equals(c)).findFirst();
            }

            public Optional<Role> findById(int id) {
                return Optional.ofNullable(roleById.get(id));
            }

            public List<Role> findAllByTenant(int t) {
                return List.copyOf(roleById.values());
            }
        };
        RbacRepository repo = new RbacRepository() {
            public UserRole save(UserRole r) {
                userRoles.removeIf(u -> u.userId().equals(r.userId()) && u.roleId() == r.roleId());
                userRoles.add(r);
                return r;
            }

            public Optional<UserRole> find(UUID u, int r) {
                return userRoles.stream().filter(x -> x.userId().equals(u) && x.roleId() == r).findFirst();
            }

            public List<UserRole> findByUserAndStatus(UUID u, vn.hsr.ticket.identity.rbac.domain.AssignmentStatus s) {
                return userRoles.stream().filter(x -> x.userId().equals(u) && x.status() == s).toList();
            }

            public List<UserRole> findByStatusBefore(vn.hsr.ticket.identity.rbac.domain.AssignmentStatus s,
                                                     java.time.Instant cutoff) {
                return userRoles.stream().filter(x -> x.status() == s && x.grantedAt().isBefore(cutoff)).toList();
            }

            public List<UserRole> findActiveByUser(UUID u) {
                return userRoles.stream().filter(x -> x.userId().equals(u)).toList();
            }

            public RoleAssignmentRequest save(RoleAssignmentRequest q) {
                requests.put(q.id(), q);
                return q;
            }

            public Optional<RoleAssignmentRequest> findRequest(UUID id) {
                return Optional.ofNullable(requests.get(id));
            }

            public List<RoleAssignmentRequest> findPendingRequests(int t) {
                return requests.values().stream().filter(q -> q.status() == RoleAssignmentRequest.Status.PENDING)
                        .toList();
            }
        };
        var tenants = new TenantQueryService(new Fakes.MemoryTenantRepository(), w.clock, Duration.ofSeconds(60));
        rbac = new RbacService(roles, repo, tenants, w.sessions, w.accounts, w.outbox, w.uow, w.clock);
    }

    private UUID user() {
        w.auth.requestLoginOtp(new RequestOtpCommand("CUSTOMER", "0912345678", "1.2.3.4"));
        return w.auth.register(new RegisterCommand("CUSTOMER", "0912345678", w.sender.lastCode, null, "APP", "d",
                "1.2.3.4", "r", Wiring.requiredConsents())).userId();
    }

    private static DomainException error(Throwable t) {
        return (DomainException) t;
    }

    @Test
    void gan_vai_tro_thuong_co_hieu_luc_ngay() {
        UUID user = user();

        var outcome = rbac.assign(new AssignRoleCommand("CUSTOMER", user, "COUNTER", Map.of("branchId", "HNI"), admin1));

        assertThat(outcome.active()).isTrue();
        assertThat(rbac.permissionsOf(user)).containsExactly("ticket.sell");
    }

    @Test
    void gan_cho_nguoi_dung_khong_ton_tai_tra_not_found() {
        assertThatThrownBy(() -> rbac.assign(
                new AssignRoleCommand("CUSTOMER", UUID.randomUUID(), "COUNTER", Map.of("branchId", "HNI"), admin1)))
                .satisfies(e -> assertThat(error(e).error()).isEqualTo(IdentityError.NOT_FOUND));
    }

    /** Phiên đã qua MFA (như đăng nhập SSO nhân viên). */
    private void mfaSession(UUID user) {
        w.sessions.open(new vn.hsr.ticket.identity.session.api.OpenSessionCommand(user, 1, "BO", null,
                List.of("fed", "mfa"), 2, Duration.ofHours(8)));
    }

    @Test
    void vai_tro_nhay_cam_cho_duyet_va_chi_nguoi_thu_hai_duyet_duoc() {
        UUID user = user();
        mfaSession(user);
        var outcome = rbac.assign(new AssignRoleCommand("CUSTOMER", user, "SYSTEM_ADMIN", Map.of(), admin1));
        assertThat(outcome.active()).isFalse();
        assertThat(rbac.pendingRequests("CUSTOMER")).hasSize(1);

        assertThatThrownBy(() -> rbac.approve(outcome.pendingRequestId(), admin1))
                .satisfies(e -> assertThat(error(e).error()).isEqualTo(IdentityError.FORBIDDEN));
        rbac.approve(outcome.pendingRequestId(), admin2);

        assertThat(rbac.permissionsOf(user)).contains("identity.user.manage");
        assertThat(rbac.pendingRequests("CUSTOMER")).isEmpty();
    }

    @Test
    void tu_choi_yeu_cau_khong_cap_quyen_va_khong_duyet_lai_duoc() {
        UUID user = user();
        var outcome = rbac.assign(new AssignRoleCommand("CUSTOMER", user, "SYSTEM_ADMIN", Map.of(), admin1));

        rbac.reject(outcome.pendingRequestId(), admin2);

        assertThat(rbac.permissionsOf(user)).isEmpty();
        assertThatThrownBy(() -> rbac.approve(outcome.pendingRequestId(), admin2))
                .satisfies(e -> assertThat(error(e).error()).isEqualTo(IdentityError.VALIDATION_FAILED));
    }

    @Test
    void ma_tran_vai_tro_liet_ke_quyen() {
        assertThat(rbac.listRoles("CUSTOMER")).extracting(r -> r.code()).containsExactlyInAnyOrder("COUNTER", "SYSTEM_ADMIN",
                "OPS_VIEWER", "REPORT_VIEWER");
    }

    @Test
    void authz_context_chi_gom_vai_tro_active_kem_pham_vi_tung_vai_tro_va_ban_gop() {
        UUID user = user();
        rbac.assign(new AssignRoleCommand("CUSTOMER", user, "COUNTER", Map.of("branchId", List.of("HNI", "DNG")), admin1));
        // Vai trò nhạy cảm còn chờ duyệt: chưa được tính.
        rbac.assign(new AssignRoleCommand("CUSTOMER", user, "SYSTEM_ADMIN", Map.of(), admin1));

        var context = rbac.authzContext(user);

        assertThat(context.userId()).isEqualTo(user);
        assertThat(context.roles()).singleElement().satisfies(g -> {
            assertThat(g.roleCode()).isEqualTo("COUNTER");
            assertThat(g.permissions()).containsExactly("ticket.sell");
            assertThat(g.scope()).containsEntry("branchId", List.of("DNG", "HNI"));
        });
        assertThat(context.permissions()).containsExactly("ticket.sell");
        assertThat(context.attrs()).containsEntry("branchId", List.of("DNG", "HNI"));
    }

    @Test
    void authz_context_cua_nguoi_khong_co_vai_tro_la_rong() {
        var context = rbac.authzContext(UUID.randomUUID());

        assertThat(context.roles()).isEmpty();
        assertThat(context.permissions()).isEmpty();
        assertThat(context.attrs()).isEmpty();
    }

    // ---- đồng bộ vai trò theo group SSO

    private vn.hsr.ticket.identity.rbac.domain.UserRole roleOf(UUID user, Role role) {
        return userRoles.stream().filter(r -> r.userId().equals(user) && r.roleId() == role.id()).findFirst()
                .orElseThrow();
    }

    @Test
    void dong_bo_group_cap_vai_tro_thieu_voi_nguon_sso_group() {
        UUID user = user();

        rbac.syncGroupRoles("CUSTOMER", user, Set.of("OPS_VIEWER"));

        assertThat(rbac.activeRoleCodes(user)).containsExactly("OPS_VIEWER");
        assertThat(roleOf(user, OPS_VIEWER).source()).isEqualTo(vn.hsr.ticket.identity.rbac.domain.GrantSource.SSO_GROUP);
        assertThat(roleOf(user, OPS_VIEWER).grantedBy()).isNull();
        assertThat(w.outbox.count(Topics.ROLE_ASSIGNED)).isOne();

        // Đăng nhập lại cùng group: không phát lại sự kiện.
        rbac.syncGroupRoles("CUSTOMER", user, Set.of("OPS_VIEWER"));
        assertThat(w.outbox.count(Topics.ROLE_ASSIGNED)).isOne();
    }

    @Test
    void roi_group_chi_thu_hoi_vai_tro_do_group_cap_khong_dung_vai_tro_admin_gan() {
        UUID user = user();
        rbac.assign(new AssignRoleCommand("CUSTOMER", user, "REPORT_VIEWER", Map.of(), admin1));
        rbac.syncGroupRoles("CUSTOMER", user, Set.of("OPS_VIEWER"));

        rbac.syncGroupRoles("CUSTOMER", user, Set.of());

        assertThat(rbac.activeRoleCodes(user)).containsExactly("REPORT_VIEWER");
        assertThat(roleOf(user, REPORT_VIEWER).grantedBy()).isEqualTo(admin1);
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.ROLE_REVOKED))
                .extracting(m -> ((vn.hsr.ticket.identity.rbac.api.RoleRevokedPayload) m.payload()).roleCode())
                .containsExactly("OPS_VIEWER");
    }

    @Test
    void vai_tro_admin_da_gan_trung_vai_tro_group_van_giu_nguon_admin() {
        UUID user = user();
        rbac.assign(new AssignRoleCommand("CUSTOMER", user, "OPS_VIEWER", Map.of(), admin1));

        rbac.syncGroupRoles("CUSTOMER", user, Set.of("OPS_VIEWER"));
        rbac.syncGroupRoles("CUSTOMER", user, Set.of());

        assertThat(rbac.activeRoleCodes(user)).containsExactly("OPS_VIEWER");
        assertThat(roleOf(user, OPS_VIEWER).source()).isEqualTo(vn.hsr.ticket.identity.rbac.domain.GrantSource.ADMIN);
    }

    @Test
    void dong_bo_group_khong_bao_gio_tu_cap_vai_tro_nhay_cam_hay_can_pham_vi() {
        UUID user = user();

        rbac.syncGroupRoles("CUSTOMER", user, Set.of("SYSTEM_ADMIN", "COUNTER", "KHONG_CO"));

        assertThat(rbac.activeRoleCodes(user)).isEmpty();
        assertThat(requests).isEmpty();
        assertThat(w.outbox.count(Topics.ROLE_ASSIGNED)).isZero();
    }

    // ---- PENDING_MFA

    private UUID approvedWithoutMfa() {
        UUID user = user();
        var outcome = rbac.assign(new AssignRoleCommand("CUSTOMER", user, "SYSTEM_ADMIN", Map.of(), admin1));
        rbac.approve(outcome.pendingRequestId(), admin2);
        return user;
    }

    @Test
    void duyet_khi_chua_co_phien_mfa_thi_cho_mfa_va_chua_co_quyen() {
        UUID user = approvedWithoutMfa();

        assertThat(roleOf(user, ADMIN).status()).isEqualTo(vn.hsr.ticket.identity.rbac.domain.AssignmentStatus.PENDING_MFA);
        assertThat(rbac.permissionsOf(user)).isEmpty();
        assertThat(rbac.authzContext(user).roles()).isEmpty();
        assertThat(rbac.pendingRequests("CUSTOMER")).isEmpty();
        assertThat(w.outbox.count(Topics.ROLE_ASSIGNED)).isZero();
    }

    @Test
    void dang_nhap_mfa_kich_hoat_vai_tro_cho_mfa_mot_lan() {
        UUID user = approvedWithoutMfa();

        assertThat(rbac.activatePendingMfa(user)).isOne();
        assertThat(rbac.activatePendingMfa(user)).isZero();

        assertThat(rbac.permissionsOf(user)).contains("identity.user.manage", "identity.role.approve");
        assertThat(w.outbox.messages).filteredOn(m -> m.topic().equals(Topics.ROLE_ASSIGNED)).singleElement()
                .satisfies(m -> assertThat(((vn.hsr.ticket.identity.rbac.api.RoleAssignedPayload) m.payload())
                        .approvedBy()).isEqualTo(admin2));
    }

    @Test
    void qua_7_ngay_chua_co_mfa_thi_bi_khoa_va_dang_nhap_sau_khong_kich_hoat() {
        UUID user = approvedWithoutMfa();
        w.clock.advance(Duration.ofDays(6));
        assertThat(rbac.lockExpiredPendingMfa(Duration.ofDays(7))).isZero();

        w.clock.advance(Duration.ofDays(2));
        assertThat(rbac.lockExpiredPendingMfa(Duration.ofDays(7))).isOne();

        assertThat(roleOf(user, ADMIN).status()).isEqualTo(vn.hsr.ticket.identity.rbac.domain.AssignmentStatus.LOCKED);
        assertThat(w.outbox.count(Topics.ROLE_REVOKED)).isOne();
        assertThat(rbac.activatePendingMfa(user)).isZero();
        assertThat(rbac.permissionsOf(user)).isEmpty();
    }

    @Test
    void vai_tro_thuong_khong_qua_cho_mfa() {
        UUID user = user();

        rbac.assign(new AssignRoleCommand("CUSTOMER", user, "OPS_VIEWER", Map.of(), admin1));

        assertThat(rbac.permissionsOf(user)).containsExactly("trip.view");
    }
}
