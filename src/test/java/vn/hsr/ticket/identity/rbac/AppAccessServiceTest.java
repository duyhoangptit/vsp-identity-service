package vn.hsr.ticket.identity.rbac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi.Action;
import vn.hsr.ticket.identity.rbac.application.AppAccessService;
import vn.hsr.ticket.identity.rbac.domain.Application;
import vn.hsr.ticket.identity.rbac.domain.ApplicationRepository;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.GrantSource;
import vn.hsr.ticket.identity.rbac.domain.RbacRepository;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

class AppAccessServiceTest {

    private static final String TENANT = "ticket-staff";

    private static final Role SYSTEM_ADMIN = new Role(1, 1, "SYSTEM_ADMIN", true, List.of(),
            Set.of("identity.user.manage", "identity.role.approve"), "identity");
    private static final Role USER_ADMIN = new Role(2, 1, "USER_ADMIN", false, List.of(),
            Set.of("identity.user.manage"), "identity");
    private static final Role APP_ACCESS_MANAGER = new Role(3, 1, "APP_ACCESS_MANAGER", true,
            List.of("applications"),
            Set.of("identity.app_access.grant", "identity.app_access.approve", "identity.staff.view"), "identity");
    private static final Role NOTIFICATION_SUPPORT = new Role(4, 1, "NOTIFICATION_SUPPORT", false, List.of(),
            Set.of("notification.message.view"), "notification");
    private static final Role NOTIFICATION_ADMIN = new Role(5, 1, "NOTIFICATION_ADMIN", true, List.of(),
            Set.of("notification.channel.manage"), "notification");
    private static final Role COUNTER_AGENT = new Role(6, 1, "COUNTER_AGENT", false, List.of("branchId"),
            Set.of("ticket.booking.sell_counter"), "ticket");
    private static final Role FILE_VIEWER = new Role(7, 1, "FILE_VIEWER", false, List.of(),
            Set.of("file.object.view"), "file");
    private static final Role ROLE_APPROVER = new Role(8, 1, "ROLE_APPROVER", false, List.of(),
            Set.of("identity.role.approve"), "identity");

    private final Map<Integer, Role> roleById = new HashMap<>();
    private final Map<String, Application> apps = new HashMap<>();
    private final List<UserRole> userRoles = new ArrayList<>();
    private final Map<UUID, RoleAssignmentRequest> requests = new HashMap<>();
    private final AppAccessApi appAccess;
    private final UUID caller = UUID.randomUUID();
    private final UUID target = UUID.randomUUID();

    AppAccessServiceTest() {
        for (Role r : List.of(SYSTEM_ADMIN, USER_ADMIN, APP_ACCESS_MANAGER, NOTIFICATION_SUPPORT, NOTIFICATION_ADMIN,
                COUNTER_AGENT, FILE_VIEWER, ROLE_APPROVER)) {
            roleById.put(r.id(), r);
        }
        app(1, "identity", true);
        app(2, "ticket", true);
        app(3, "notification", true);
        app(4, "file", true);
        RoleRepository roles = new RoleRepository() {
            public Optional<Role> findByCode(int t, String c) {
                return roleById.values().stream().filter(r -> r.tenantId() == t && r.code().equals(c)).findFirst();
            }

            public Optional<Role> findById(int id) {
                return Optional.ofNullable(roleById.get(id));
            }

            public List<Role> findAllByTenant(int t) {
                return roleById.values().stream().filter(r -> r.tenantId() == t).toList();
            }
        };
        ApplicationRepository applications = new ApplicationRepository() {
            public Optional<Application> findByCode(String code) {
                return Optional.ofNullable(apps.get(code));
            }

            public List<Application> findAll() {
                return List.copyOf(apps.values());
            }
        };
        RbacRepository repo = new RbacRepository() {
            public UserRole save(UserRole r) {
                userRoles.add(r);
                return r;
            }

            public Optional<UserRole> find(UUID u, int r) {
                return userRoles.stream().filter(x -> x.userId().equals(u) && x.roleId() == r).findFirst();
            }

            // Giống câu SQL thật: chỉ dòng ACTIVE.
            public List<UserRole> findActiveByUser(UUID u) {
                return userRoles.stream().filter(x -> x.userId().equals(u) && x.status() == AssignmentStatus.ACTIVE)
                        .toList();
            }

            public List<UserRole> findByUserAndStatus(UUID u, AssignmentStatus s) {
                return userRoles.stream().filter(x -> x.userId().equals(u) && x.status() == s).toList();
            }

            public List<UserRole> findByStatusBefore(AssignmentStatus s, Instant cutoff) {
                return List.of();
            }

            public RoleAssignmentRequest save(RoleAssignmentRequest q) {
                requests.put(q.id(), q);
                return q;
            }

            public Optional<RoleAssignmentRequest> findRequest(UUID id) {
                return Optional.ofNullable(requests.get(id));
            }

            public List<RoleAssignmentRequest> findPendingRequests(int t) {
                return List.copyOf(requests.values());
            }

            public int expirePendingRequests(Instant cutoff, Instant now) {
                return 0;
            }

            public List<UserRole> findRecertificationDue(int t, Instant cutoff, int limit) {
                return List.of();
            }

            public List<UserRole> findNotRevokedByUser(UUID u) {
                return List.of();
            }

            public java.util.Set<UUID> findActiveUserIds(java.util.Set<Integer> ids) {
                return java.util.Set.of();
            }

            public List<RoleAssignmentRequest> findRequests(int t, RoleAssignmentRequest.Status s, UUID u, int limit) {
                return List.of();
            }
        };
        TenantApi tenants = new TenantApi() {
            public TenantView requireByCode(String code) {
                if (!TENANT.equals(code)) {
                    throw new DomainException(IdentityError.NOT_FOUND);
                }
                return new TenantView(1, TENANT, "STAFF", "https://id/t/ticket-staff");
            }

            public TenantView requireById(int id) {
                return requireByCode(TENANT);
            }

            public List<TenantView> listActive() {
                return List.of(requireByCode(TENANT));
            }
        };
        appAccess = new AppAccessService(roles, repo, applications, tenants);
    }

    private void app(int id, String code, boolean active) {
        apps.put(code, new Application(id, code, code, active));
    }

    private void give(UUID user, Role role, Map<String, Object> scope, AssignmentStatus status) {
        userRoles.add(new UserRole(user, role.id(), scope, status, null, null, GrantSource.ADMIN, Instant.EPOCH));
    }

    private void give(UUID user, Role role, Map<String, Object> scope) {
        give(user, role, scope, AssignmentStatus.ACTIVE);
    }

    private void appAccessManager(List<String> applications) {
        give(caller, APP_ACCESS_MANAGER, Map.of("applications", applications));
    }

    private Executable grant(String roleCode) {
        return () -> appAccess.requireForRole(caller, TENANT, roleCode, target, Action.GRANT);
    }

    private Executable approve(String roleCode) {
        return () -> appAccess.requireForRole(caller, TENANT, roleCode, target, Action.APPROVE);
    }

    private static void ok(Executable call) {
        assertThatCode(call::execute).doesNotThrowAnyException();
    }

    private static void fails(Executable call, IdentityError expected) {
        assertThatThrownBy(call::execute)
                .isInstanceOfSatisfying(DomainException.class, e -> assertThat(e.error()).isEqualTo(expected));
    }

    @Test
    void user_admin_cap_duoc_moi_application() {
        give(caller, USER_ADMIN, Map.of());

        ok(grant("NOTIFICATION_SUPPORT"));
        ok(grant("SYSTEM_ADMIN"));
        ok(grant("COUNTER_AGENT"));
    }

    @Test
    void user_admin_khong_duyet_duoc() {
        give(caller, USER_ADMIN, Map.of());

        fails(approve("NOTIFICATION_ADMIN"), IdentityError.FORBIDDEN);
        fails(approve("SYSTEM_ADMIN"), IdentityError.FORBIDDEN);
    }

    @Test
    void role_approve_duyet_duoc_moi_application_nhung_khong_cap_duoc() {
        give(caller, ROLE_APPROVER, Map.of());

        ok(approve("NOTIFICATION_ADMIN"));
        ok(approve("SYSTEM_ADMIN"));
        fails(grant("NOTIFICATION_SUPPORT"), IdentityError.FORBIDDEN);
    }

    @Test
    void app_access_cap_duoc_trong_pham_vi() {
        appAccessManager(List.of("notification"));

        ok(grant("NOTIFICATION_SUPPORT"));
        ok(approve("NOTIFICATION_ADMIN"));
    }

    @Test
    void app_access_ngoai_pham_vi_bi_tu_choi() {
        appAccessManager(List.of("notification"));

        fails(grant("COUNTER_AGENT"), IdentityError.FORBIDDEN);
        fails(approve("COUNTER_AGENT"), IdentityError.FORBIDDEN);
    }

    @Test
    void app_access_sao_khong_gom_identity() {
        appAccessManager(List.of("*"));

        fails(grant("USER_ADMIN"), IdentityError.FORBIDDEN);
        fails(approve("SYSTEM_ADMIN"), IdentityError.FORBIDDEN);
        ok(grant("COUNTER_AGENT"));
        ok(grant("NOTIFICATION_SUPPORT"));
    }

    @Test
    void app_access_khong_cap_duoc_role_cua_identity() {
        appAccessManager(List.of("*"));

        fails(grant("APP_ACCESS_MANAGER"), IdentityError.FORBIDDEN);
    }

    @Test
    void role_mang_permission_identity_chi_cap_qua_quyen_toan_cuc() {
        // Dữ liệu lệch (DB đã chặn): role gắn app notification nhưng mang permission identity.*.
        Role leaked = new Role(9, 1, "NOTIFICATION_LEAKED", false, List.of(),
                Set.of("notification.message.view", "identity.user.manage"), "notification");
        roleById.put(leaked.id(), leaked);
        appAccessManager(List.of("notification", "*"));

        fails(grant("NOTIFICATION_LEAKED"), IdentityError.FORBIDDEN);
        fails(approve("NOTIFICATION_LEAKED"), IdentityError.FORBIDDEN);
        fails(() -> appAccess.requireForRole(caller, TENANT, "NOTIFICATION_LEAKED", target, Action.REVOKE),
                IdentityError.FORBIDDEN);

        give(caller, USER_ADMIN, Map.of());
        ok(grant("NOTIFICATION_LEAKED"));
    }

    @Test
    void app_access_khong_tu_cap_cho_minh() {
        appAccessManager(List.of("notification"));

        fails(() -> appAccess.requireForRole(caller, TENANT, "NOTIFICATION_SUPPORT", caller, Action.GRANT),
                IdentityError.FORBIDDEN);

        give(caller, USER_ADMIN, Map.of());
        ok(() -> appAccess.requireForRole(caller, TENANT, "NOTIFICATION_SUPPORT", caller, Action.GRANT));
    }

    @Test
    void role_app_access_chua_active_khong_co_quyen() {
        give(caller, APP_ACCESS_MANAGER, Map.of("applications", List.of("notification")),
                AssignmentStatus.PENDING_MFA);

        fails(grant("NOTIFICATION_SUPPORT"), IdentityError.FORBIDDEN);
        assertThat(appAccess.applications(caller, Action.GRANT)).isEmpty();
    }

    @Test
    void role_khac_mang_scope_applications_khong_mo_rong_quyen() {
        // Phạm vi đọc theo từng role: scope của role không có APP_GRANT không được tính.
        appAccessManager(List.of("notification"));
        give(caller, COUNTER_AGENT, Map.of("branchId", List.of("HNI"), "applications", List.of("*")));

        fails(grant("COUNTER_AGENT"), IdentityError.FORBIDDEN);
        assertThat(appAccess.applications(caller, Action.GRANT)).containsExactly("notification");
    }

    @Test
    void application_tat_khong_gan_moi_duoc() {
        app(4, "file", false);

        appAccessManager(List.of("file"));
        fails(grant("FILE_VIEWER"), IdentityError.VALIDATION_FAILED);

        UUID admin = UUID.randomUUID();
        give(admin, USER_ADMIN, Map.of());
        fails(() -> appAccess.requireForRole(admin, TENANT, "FILE_VIEWER", target, Action.GRANT),
                IdentityError.VALIDATION_FAILED);
    }

    @Test
    void applications_tra_dung_tap() {
        appAccessManager(List.of("notification", "file"));
        assertThat(appAccess.applications(caller, Action.GRANT)).containsExactlyInAnyOrder("notification", "file");
        assertThat(appAccess.applications(caller, Action.APPROVE)).containsExactlyInAnyOrder("notification", "file");

        UUID star = UUID.randomUUID();
        give(star, APP_ACCESS_MANAGER, Map.of("applications", List.of("*")));
        assertThat(appAccess.applications(star, Action.GRANT))
                .containsExactlyInAnyOrder("ticket", "notification", "file");

        UUID admin = UUID.randomUUID();
        give(admin, USER_ADMIN, Map.of());
        assertThat(appAccess.applications(admin, Action.GRANT))
                .containsExactlyInAnyOrder("identity", "ticket", "notification", "file");
        assertThat(appAccess.applications(admin, Action.APPROVE)).isEmpty();

        assertThat(appAccess.applications(UUID.randomUUID(), Action.GRANT)).isEmpty();
    }

    @Test
    void applications_gom_ca_application_tat() {
        app(4, "file", false);

        appAccessManager(List.of("file"));
        assertThat(appAccess.applications(caller, Action.GRANT)).containsExactly("file");
        assertThat(appAccess.applications(caller, Action.APPROVE)).containsExactly("file");

        UUID star = UUID.randomUUID();
        give(star, APP_ACCESS_MANAGER, Map.of("applications", List.of("*")));
        assertThat(appAccess.applications(star, Action.APPROVE))
                .containsExactlyInAnyOrder("ticket", "notification", "file");

        UUID approver = UUID.randomUUID();
        give(approver, ROLE_APPROVER, Map.of());
        assertThat(appAccess.applications(approver, Action.APPROVE))
                .containsExactlyInAnyOrder("identity", "ticket", "notification", "file");
        assertThat(appAccess.applications(approver, Action.REJECT))
                .containsExactlyInAnyOrder("identity", "ticket", "notification", "file");
    }

    @Test
    void duyet_yeu_cau_theo_application_cua_role() {
        appAccessManager(List.of("notification"));
        UUID notif = UUID.randomUUID();
        UUID ticket = UUID.randomUUID();
        requests.put(notif, new RoleAssignmentRequest(notif, target, NOTIFICATION_ADMIN.id(), UUID.randomUUID(),
                Map.of(), Instant.EPOCH));
        requests.put(ticket, new RoleAssignmentRequest(ticket, target, COUNTER_AGENT.id(), UUID.randomUUID(),
                Map.of("branchId", "HNI"), Instant.EPOCH));

        ok(() -> appAccess.requireForRequest(caller, notif, Action.APPROVE));
        fails(() -> appAccess.requireForRequest(caller, ticket, Action.APPROVE), IdentityError.FORBIDDEN);
        fails(() -> appAccess.requireForRequest(caller, UUID.randomUUID(), Action.APPROVE), IdentityError.NOT_FOUND);
    }

    // ---- thu hồi (REVOKE)

    private Executable revoke(UUID who, String roleCode, UUID targetUser) {
        return () -> appAccess.requireForRole(who, TENANT, roleCode, targetUser, Action.REVOKE);
    }

    @Test
    void app_access_tu_thu_hoi_role_cua_minh_duoc() {
        appAccessManager(List.of("notification"));

        ok(revoke(caller, "NOTIFICATION_SUPPORT", caller));
        ok(revoke(caller, "NOTIFICATION_SUPPORT", target));
        // Tự cấp vẫn bị chặn.
        fails(() -> appAccess.requireForRole(caller, TENANT, "NOTIFICATION_SUPPORT", caller, Action.GRANT),
                IdentityError.FORBIDDEN);
    }

    @Test
    void thu_hoi_role_cua_application_tat_van_duoc() {
        app(4, "file", false);
        appAccessManager(List.of("file"));
        ok(revoke(caller, "FILE_VIEWER", target));

        UUID admin = UUID.randomUUID();
        give(admin, USER_ADMIN, Map.of());
        ok(revoke(admin, "FILE_VIEWER", target));
    }

    @Test
    void app_access_thu_hoi_ngoai_pham_vi_bi_tu_choi() {
        appAccessManager(List.of("notification"));

        fails(revoke(caller, "COUNTER_AGENT", target), IdentityError.FORBIDDEN);
        fails(revoke(caller, "USER_ADMIN", target), IdentityError.FORBIDDEN);
        // Quyền duyệt không cho thu hồi.
        UUID approver = UUID.randomUUID();
        give(approver, ROLE_APPROVER, Map.of());
        fails(revoke(approver, "NOTIFICATION_SUPPORT", target), IdentityError.FORBIDDEN);
    }

    private UUID pendingRequest(UUID user, Role role) {
        UUID id = UUID.randomUUID();
        requests.put(id, new RoleAssignmentRequest(id, user, role.id(), UUID.randomUUID(), Map.of(), Instant.EPOCH));
        return id;
    }

    @Test
    void duyet_yeu_cau_cua_application_tat_bi_tu_choi() {
        app(4, "file", false);
        UUID request = pendingRequest(target, FILE_VIEWER);

        appAccessManager(List.of("file"));
        fails(() -> appAccess.requireForRequest(caller, request, Action.APPROVE), IdentityError.VALIDATION_FAILED);

        UUID approver = UUID.randomUUID();
        give(approver, ROLE_APPROVER, Map.of());
        fails(() -> appAccess.requireForRequest(approver, request, Action.APPROVE), IdentityError.VALIDATION_FAILED);

        // Chưa có quyền thì vẫn FORBIDDEN trước (không lộ trạng thái app).
        fails(() -> appAccess.requireForRequest(UUID.randomUUID(), request, Action.APPROVE),
                IdentityError.FORBIDDEN);

        // Rà soát (requireForRole APPROVE) không kiểm app tắt.
        ok(approve("FILE_VIEWER"));
    }

    @Test
    void app_access_khong_tu_duyet_yeu_cau_cho_minh() {
        appAccessManager(List.of("notification"));
        UUID own = pendingRequest(caller, NOTIFICATION_ADMIN);

        fails(() -> appAccess.requireForRequest(caller, own, Action.APPROVE), IdentityError.FORBIDDEN);
    }

    @Test
    void nguoi_yeu_cau_khong_tu_duyet_yeu_cau_minh_tao() {
        UUID own = UUID.randomUUID();
        requests.put(own, new RoleAssignmentRequest(own, target, NOTIFICATION_ADMIN.id(), caller, Map.of(),
                Instant.EPOCH));

        // Bốn mắt: cả đường APP_* lẫn GLOBAL, kiểm ngay ở bước phân quyền.
        appAccessManager(List.of("notification"));
        fails(() -> appAccess.requireForRequest(caller, own, Action.APPROVE), IdentityError.FORBIDDEN);
        give(caller, ROLE_APPROVER, Map.of());
        fails(() -> appAccess.requireForRequest(caller, own, Action.APPROVE), IdentityError.FORBIDDEN);
        // Tự rút (từ chối) yêu cầu của mình thì được.
        ok(() -> appAccess.requireForRequest(caller, own, Action.REJECT));
    }

    @Test
    void tu_choi_yeu_cau_cua_application_tat_duoc() {
        app(4, "file", false);
        UUID request = pendingRequest(target, FILE_VIEWER);

        appAccessManager(List.of("file"));
        ok(() -> appAccess.requireForRequest(caller, request, Action.REJECT));
        fails(() -> appAccess.requireForRequest(caller, request, Action.APPROVE), IdentityError.VALIDATION_FAILED);

        UUID approver = UUID.randomUUID();
        give(approver, ROLE_APPROVER, Map.of());
        ok(() -> appAccess.requireForRequest(approver, request, Action.REJECT));

        // Từ chối vẫn cần quyền duyệt và đúng phạm vi.
        fails(() -> appAccess.requireForRequest(UUID.randomUUID(), request, Action.REJECT), IdentityError.FORBIDDEN);
        UUID notificationOnly = UUID.randomUUID();
        give(notificationOnly, APP_ACCESS_MANAGER, Map.of("applications", List.of("notification")));
        fails(() -> appAccess.requireForRequest(notificationOnly, request, Action.REJECT), IdentityError.FORBIDDEN);
        UUID grantOnly = UUID.randomUUID();
        give(grantOnly, USER_ADMIN, Map.of());
        fails(() -> appAccess.requireForRequest(grantOnly, request, Action.REJECT), IdentityError.FORBIDDEN);

        // Tự từ chối yêu cầu của mình qua đường APP_* được (không phải cấp quyền).
        UUID own = pendingRequest(caller, FILE_VIEWER);
        ok(() -> appAccess.requireForRequest(caller, own, Action.REJECT));
    }

    @Test
    void kiem_yeu_cau_chi_nhan_approve_hoac_reject() {
        UUID request = pendingRequest(target, NOTIFICATION_ADMIN);
        assertThatThrownBy(() -> appAccess.requireForRequest(caller, request, Action.GRANT))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> appAccess.requireForRequest(caller, request, Action.REVOKE))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
