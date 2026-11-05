package vn.hsr.ticket.identity.rbac.application;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi;
import vn.hsr.ticket.identity.rbac.domain.Application;
import vn.hsr.ticket.identity.rbac.domain.ApplicationRepository;
import vn.hsr.ticket.identity.rbac.domain.AssignmentStatus;
import vn.hsr.ticket.identity.rbac.domain.RbacRepository;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleAssignmentRequest;
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;
import vn.hsr.ticket.identity.rbac.domain.UserRole;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Kiểm "caller có được cấp/duyệt vai trò của application A không" (spec 5.2). Quyền đọc từ các vai trò ACTIVE của
 * caller trong DB; phạm vi {@code applications} đọc theo đúng vai trò mang permission APP_*, không gộp giữa các vai trò.
 */
public class AppAccessService implements AppAccessApi {

    /** App quản trị danh tính: vai trò của nó chỉ cấp/duyệt được qua đường GLOBAL. */
    static final String IDENTITY_APP = "identity";

    private final RoleRepository roles;
    private final RbacRepository repository;
    private final ApplicationRepository applications;
    private final TenantApi tenants;

    public AppAccessService(RoleRepository roles, RbacRepository repository, ApplicationRepository applications,
                            TenantApi tenants) {
        this.roles = roles;
        this.repository = repository;
        this.applications = applications;
        this.tenants = tenants;
    }

    @Override
    public void requireForRole(UUID caller, String tenantCode, String roleCode, UUID targetUserId, Action action) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Role role = roles.findByCode(tenant.id(), roleCode)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy vai trò"));
        require(caller, role, targetUserId, action, action == Action.GRANT);
    }

    @Override
    public void requireForRequest(UUID caller, UUID requestId, Action action) {
        if (action != Action.APPROVE && action != Action.REJECT) {
            throw new IllegalArgumentException("Yêu cầu gán vai trò chỉ kiểm APPROVE hoặc REJECT: " + action);
        }
        RoleAssignmentRequest request = repository.findRequest(requestId)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        Role role = roles.findById(request.roleId())
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND));
        // Duyệt yêu cầu là cấp mới: app tắt thì không duyệt được; từ chối thì được.
        require(caller, role, request.userId(), action, action == Action.APPROVE);
        // Bốn mắt (mọi đường): người tạo yêu cầu không tự duyệt; RoleAssignmentRequest.approve cũng chặn.
        if (action == Action.APPROVE && caller.equals(request.requestedBy())) {
            throw new DomainException(IdentityError.FORBIDDEN, "Người duyệt phải khác người yêu cầu");
        }
    }

    @Override
    public Set<String> applications(UUID caller, Action action) {
        Grants grants = grantsOf(caller, action);
        Set<String> all = applications.findAll().stream().map(Application::code).collect(Collectors.toSet());
        if (grants.global()) {
            return Set.copyOf(all);
        }
        Set<String> result = new HashSet<>();
        for (String app : grants.scoped()) {
            if (ALL.equals(app)) {
                all.stream().filter(a -> !IDENTITY_APP.equals(a)).forEach(result::add);
            } else if (!IDENTITY_APP.equals(app)) {
                result.add(app);
            }
        }
        return Set.copyOf(result);
    }

    /**
     * @param newGrant thao tác tạo quyền mới (gán, duyệt yêu cầu): app {@code DISABLED} thì {@code VALIDATION_FAILED},
     *                 kiểm sau quyền để người không có quyền không biết trạng thái app
     */
    private void require(UUID caller, Role role, UUID targetUserId, Action action, boolean newGrant) {
        String app = role.application();
        Grants grants = grantsOf(caller, action);
        if (!grants.global()) {
            boolean inScope = !identityRole(role)
                    && (grants.scoped().contains(ALL) || grants.scoped().contains(app));
            if (!inScope) {
                throw new DomainException(IdentityError.FORBIDDEN, "Không có quyền trên ứng dụng của vai trò");
            }
            // Đường app_access không được tự cấp/duyệt cho chính mình; tự thu hồi, tự từ chối thì được (spec 5.2).
            if ((action == Action.GRANT || action == Action.APPROVE) && caller.equals(targetUserId)) {
                throw new DomainException(IdentityError.FORBIDDEN, "Không tự cấp quyền cho chính mình");
            }
        }
        if (newGrant && !applications.findByCode(app).map(Application::active).orElse(false)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Ứng dụng của vai trò đang tắt");
        }
    }

    /**
     * Vai trò của app identity, hoặc vai trò mang permission {@code identity.*} (phòng thủ thêm ngoài bất biến DB
     * "role chỉ chứa permission cùng application"): chỉ cấp/duyệt/thu hồi qua đường GLOBAL.
     */
    private static boolean identityRole(Role role) {
        return IDENTITY_APP.equals(role.application())
                || role.permissions().stream().anyMatch(p -> p.startsWith(IDENTITY_APP + "."));
    }

    /**
     * Quyền của caller cho action: {@code global} khi có vai trò ACTIVE mang permission GLOBAL; {@code scoped} là hợp
     * các phạm vi {@code applications} của từng vai trò ACTIVE mang permission APP_*.
     */
    private Grants grantsOf(UUID caller, Action action) {
        boolean approve = action == Action.APPROVE || action == Action.REJECT;
        String global = approve ? GLOBAL_APPROVE : GLOBAL_GRANT;
        String scopedPermission = approve ? APP_APPROVE : APP_GRANT;
        boolean isGlobal = false;
        Set<String> scoped = new HashSet<>();
        for (UserRole userRole : repository.findActiveByUser(caller)) {
            if (userRole.status() != AssignmentStatus.ACTIVE) {
                continue;
            }
            Role role = roles.findById(userRole.roleId()).orElse(null);
            if (role == null) {
                continue;
            }
            if (role.permissions().contains(global)) {
                isGlobal = true;
            }
            if (role.permissions().contains(scopedPermission)) {
                scoped.addAll(scopeApplications(userRole.scope()));
            }
        }
        return new Grants(isGlobal, scoped);
    }

    /** Phạm vi {@code applications} phải là mảng chuỗi; dạng khác coi như không có phạm vi nào. */
    private static List<String> scopeApplications(Map<String, Object> scope) {
        if (scope.get(SCOPE_KEY) instanceof Collection<?> values) {
            return values.stream().filter(String.class::isInstance).map(String.class::cast).toList();
        }
        return List.of();
    }

    private record Grants(boolean global, Set<String> scoped) {
    }
}
