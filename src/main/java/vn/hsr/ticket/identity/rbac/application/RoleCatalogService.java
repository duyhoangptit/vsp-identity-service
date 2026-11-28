package vn.hsr.ticket.identity.rbac.application;

import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.rbac.api.PermissionChangedPayload;
import vn.hsr.ticket.identity.rbac.api.PermissionView;
import vn.hsr.ticket.identity.rbac.api.RoleCatalogApi;
import vn.hsr.ticket.identity.rbac.domain.Application;
import vn.hsr.ticket.identity.rbac.domain.ApplicationRepository;
import vn.hsr.ticket.identity.rbac.domain.Permission;
import vn.hsr.ticket.identity.rbac.domain.PermissionRepository;
import vn.hsr.ticket.identity.rbac.domain.RbacRepository;
import vn.hsr.ticket.identity.rbac.domain.Role;
import vn.hsr.ticket.identity.rbac.domain.RoleCatalogRepository;
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.rbac.api.RoleChangedPayload;
import vn.hsr.ticket.identity.rbac.api.RoleDetailView;
import vn.hsr.ticket.identity.rbac.api.RoleDraft;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.shared.kernel.Topics;
import vn.hsr.ticket.identity.shared.port.GroupMappingPort;
import vn.hsr.ticket.identity.shared.port.OutboxPort;
import vn.hsr.ticket.identity.shared.port.UnitOfWorkPort;

/**
 * Danh mục mã quyền và vai trò quản lý qua API (spec 5.12, 5.13). Application {@code identity} chỉ đọc: sửa được thì
 * người có {@code identity.role.manage} tự nâng quyền hoặc khoá cả hệ thống.
 */
public class RoleCatalogService implements RoleCatalogApi {

    static final String IDENTITY_APP = AppAccessService.IDENTITY_APP;
    static final Pattern PERMISSION_CODE = Pattern.compile("^[a-z][a-z0-9-]*\\.[a-z][a-z0-9_]*\\.[a-z][a-z0-9_]*$");
    static final int MAX_PERMISSION_CODE = 64;
    static final int MAX_DESCRIPTION = 255;
    static final Pattern ROLE_CODE = Pattern.compile("^[A-Z][A-Z0-9_]{1,39}$");
    static final Pattern SCOPE_KEY = Pattern.compile("^[a-z][A-Za-z0-9]{0,39}$");
    static final int MAX_ROLE_NAME = 100;

    private final RoleRepository roles;
    private final RoleCatalogRepository catalog;
    private final PermissionRepository permissions;
    private final RbacRepository assignments;
    private final ApplicationRepository applications;
    private final TenantApi tenants;
    private final GroupMappingPort groupMappings;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public RoleCatalogService(RoleRepository roles, RoleCatalogRepository catalog, PermissionRepository permissions,
                              RbacRepository assignments,
                              ApplicationRepository applications, TenantApi tenants, GroupMappingPort groupMappings,
                              OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.roles = roles;
        this.catalog = catalog;
        this.permissions = permissions;
        this.assignments = assignments;
        this.applications = applications;
        this.tenants = tenants;
        this.groupMappings = groupMappings;
        this.outbox = outbox;
        this.unitOfWork = unitOfWork;
        this.clock = clock;
    }

    // ---- mã quyền

    @Override
    public List<PermissionView> permissions(String app) {
        Map<String, Integer> counts = permissions.activeRoleCounts();
        return permissions.findAll().stream().filter(p -> app == null || app.equals(p.application()))
                .map(p -> view(p, counts)).toList();
    }

    @Override
    public PermissionView createPermission(String code, String descriptionVi, UUID by) {
        if (code == null || code.length() > MAX_PERMISSION_CODE || !PERMISSION_CODE.matcher(code).matches()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Mã quyền phải dạng <app>.<tài nguyên>.<hành động>");
        }
        String appCode = code.substring(0, code.indexOf('.'));
        if (IDENTITY_APP.equals(appCode)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Không thêm mã quyền của ứng dụng identity");
        }
        Application app = applications.findByCode(appCode)
                .orElseThrow(() -> new DomainException(IdentityError.VALIDATION_FAILED, "Ứng dụng không tồn tại"));
        String description = description(descriptionVi);
        return unitOfWork.execute(() -> {
            if (permissions.findByCode(code).isPresent()) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Mã quyền đã tồn tại");
            }
            Permission created = permissions.insert(code, app.id(), description);
            permissionChanged(created, "CREATED", by);
            return view(created, Map.of());
        });
    }

    @Override
    public PermissionView updatePermission(String code, String descriptionVi, UUID by) {
        String description = description(descriptionVi);
        return unitOfWork.execute(() -> {
            Permission current = editable(code);
            permissions.updateDescription(code, description);
            Permission updated = permissions.findByCode(code).orElseThrow();
            permissionChanged(updated, "UPDATED", by);
            return view(updated, permissions.activeRoleCounts());
        });
    }

    @Override
    public void deletePermission(String code, UUID by) {
        unitOfWork.run(() -> {
            Permission current = editable(code);
            if (permissions.inAnyRole(code)) {
                throw new DomainException(IdentityError.IN_USE, "Mã quyền đang nằm trong vai trò");
            }
            permissions.delete(code);
            permissionChanged(current, "DELETED", by);
        });
    }

    // ---- vai trò

    @Override
    public List<RoleDetailView> roles(String tenantCode, String app, boolean includeArchived) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Map<Integer, Integer> holders = catalog.holderCounts(tenant.id());
        Map<String, String> descriptions = descriptions();
        return roles.findAllByTenant(tenant.id()).stream()
                .filter(r -> includeArchived || !r.archived())
                .filter(r -> app == null || app.equals(r.application()))
                .sorted(java.util.Comparator.comparing(Role::code))
                .map(r -> view(r, holders, descriptions)).toList();
    }

    @Override
    public RoleDetailView role(String tenantCode, String code) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        Role role = roles.findByCode(tenant.id(), code)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy vai trò"));
        return view(role, catalog.holderCounts(tenant.id()), descriptions());
    }

    @Override
    public RoleDetailView createRole(String tenantCode, String code, String application, RoleDraft draft, UUID by) {
        if (code == null || !ROLE_CODE.matcher(code).matches()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Mã vai trò dạng CHU_HOA, 2 đến 40 ký tự");
        }
        boolean appOk = application != null && !IDENTITY_APP.equals(application)
                && applications.findByCode(application).map(Application::active).orElse(false);
        if (!appOk) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Ứng dụng không hợp lệ hoặc đang tắt");
        }
        String name = roleName(draft.nameVi());
        validateKeys(draft.requiredScopeKeys());
        validatePermissions(application, draft.permissions());
        TenantView tenant = tenants.requireByCode(tenantCode);
        return unitOfWork.execute(() -> {
            if (roles.findByCode(tenant.id(), code).isPresent()) {
                throw new DomainException(IdentityError.IDENTIFIER_EXISTS, "Mã vai trò đã tồn tại");
            }
            Role created = catalog.insert(tenant.id(), code, name, application, draft.sensitive(),
                    draft.requiredScopeKeys(), by);
            catalog.replacePermissions(created.id(), draft.permissions());
            roleChanged(created.code(), application, "CREATED", draft.permissions(), Set.of(), draft.sensitive(), by);
            return view(roles.findById(created.id()).orElseThrow(), Map.of(), descriptions());
        });
    }

    @Override
    public RoleDetailView updateRole(String tenantCode, String code, RoleDraft draft, long expectedVersion, UUID by) {
        String name = roleName(draft.nameVi());
        validateKeys(draft.requiredScopeKeys());
        TenantView tenant = tenants.requireByCode(tenantCode);
        return unitOfWork.execute(() -> {
            Role current = editableRole(tenant.id(), code);
            if (current.version() != expectedVersion) {
                throw new DomainException(IdentityError.VERSION_CONFLICT);
            }
            validatePermissions(current.application(), draft.permissions());
            Map<Integer, Integer> holders = catalog.holderCounts(tenant.id());
            boolean keysChanged = !new HashSet<>(current.requiredScopeKeys()).equals(new HashSet<>(draft.requiredScopeKeys()));
            if (keysChanged && holders.getOrDefault(current.id(), 0) > 0) {
                throw new DomainException(IdentityError.IN_USE, "Không đổi khoá phạm vi khi vai trò còn người giữ");
            }
            catalog.update(current.id(), name, draft.sensitive(), draft.requiredScopeKeys(), by);
            catalog.replacePermissions(current.id(), draft.permissions());
            Set<String> added = new HashSet<>(draft.permissions());
            added.removeAll(current.permissions());
            Set<String> removed = new HashSet<>(current.permissions());
            removed.removeAll(draft.permissions());
            roleChanged(code, current.application(), "UPDATED", added, removed, draft.sensitive(), by);
            return view(roles.findById(current.id()).orElseThrow(), holders, descriptions());
        });
    }

    @Override
    public void archiveRole(String tenantCode, String code, UUID by) {
        TenantView tenant = tenants.requireByCode(tenantCode);
        unitOfWork.run(() -> {
            Role current = editableRole(tenant.id(), code);
            if (catalog.holderCounts(tenant.id()).getOrDefault(current.id(), 0) > 0
                    || catalog.hasPendingRequest(current.id()) || groupMappings.isMapped(current.id())) {
                throw new DomainException(IdentityError.IN_USE,
                        "Vai trò còn người giữ, yêu cầu chờ duyệt hoặc được map từ group SSO");
            }
            catalog.archive(current.id(), by);
            roleChanged(code, current.application(), "ARCHIVED", Set.of(), Set.of(), current.sensitive(), by);
        });
    }

    private Role editableRole(int tenantId, String code) {
        Role role = catalog.lockByCode(tenantId, code)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy vai trò"));
        if (IDENTITY_APP.equals(role.application())
                || role.permissions().stream().anyMatch(p -> p.startsWith(IDENTITY_APP + "."))) {
            throw new DomainException(IdentityError.FORBIDDEN, "Vai trò của ứng dụng identity chỉ đọc");
        }
        if (role.archived()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Vai trò đã lưu trữ");
        }
        return role;
    }

    private static String roleName(String value) {
        String trimmed = value == null ? "" : value.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_ROLE_NAME) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Tên vai trò từ 1 đến 100 ký tự");
        }
        return trimmed;
    }

    /** Khoá {@code applications} dành cho vai trò {@code identity} (APP_ACCESS_MANAGER). */
    private static void validateKeys(List<String> keys) {
        if (new HashSet<>(keys).size() != keys.size()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Khoá phạm vi bị trùng");
        }
        for (String key : keys) {
            if (key == null || !SCOPE_KEY.matcher(key).matches() || AppAccessService.IDENTITY_APP.equals(key)
                    || vn.hsr.ticket.identity.rbac.api.AppAccessApi.SCOPE_KEY.equals(key)) {
                throw new DomainException(IdentityError.VALIDATION_FAILED, "Khoá phạm vi không hợp lệ");
            }
        }
    }

    private void validatePermissions(String application, Set<String> codes) {
        for (String code : codes) {
            boolean ok = permissions.findByCode(code).map(p -> p.application().equals(application)).orElse(false);
            if (!ok) {
                throw new DomainException(IdentityError.VALIDATION_FAILED,
                        "Mã quyền không tồn tại hoặc khác ứng dụng của vai trò");
            }
        }
    }

    private Map<String, String> descriptions() {
        Map<String, String> result = new java.util.HashMap<>();
        permissions.findAll().forEach(p -> result.put(p.code(), p.descriptionVi()));
        return result;
    }

    private static RoleDetailView view(Role r, Map<Integer, Integer> holders, Map<String, String> descriptions) {
        Map<String, String> described = new TreeMap<>();
        r.permissions().forEach(code -> described.put(code, descriptions.get(code)));
        boolean editable = !IDENTITY_APP.equals(r.application()) && !r.archived();
        return new RoleDetailView(r.code(), r.nameVi(), r.application(), r.sensitive(), r.requiredScopeKeys(),
                java.util.Collections.unmodifiableMap(described), r.status(), holders.getOrDefault(r.id(), 0), editable,
                r.version(), r.updatedAt());
    }

    private void roleChanged(String code, String application, String change, Set<String> added, Set<String> removed,
                             boolean sensitive, UUID by) {
        outbox.append(OutboxPort.OutboxMessage.of("Role", code, Topics.ROLE_CHANGED, "RoleChanged",
                new RoleChangedPayload(code, application, change, List.copyOf(new TreeSet<>(added)),
                        List.copyOf(new TreeSet<>(removed)), sensitive, by, clock.instant())));
    }

    private Permission editable(String code) {
        Permission p = permissions.findByCode(code)
                .orElseThrow(() -> new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy mã quyền"));
        if (IDENTITY_APP.equals(p.application())) {
            throw new DomainException(IdentityError.FORBIDDEN, "Mã quyền của ứng dụng identity chỉ đọc");
        }
        return p;
    }

    private static String description(String value) {
        String trimmed = value == null ? "" : value.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_DESCRIPTION) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Mô tả từ 1 đến 255 ký tự");
        }
        return trimmed;
    }

    private static PermissionView view(Permission p, Map<String, Integer> counts) {
        return new PermissionView(p.code(), p.application(), p.descriptionVi(), counts.getOrDefault(p.code(), 0),
                !IDENTITY_APP.equals(p.application()));
    }

    private void permissionChanged(Permission p, String change, UUID by) {
        outbox.append(OutboxPort.OutboxMessage.of("Permission", p.code(), Topics.PERMISSION_CHANGED,
                "PermissionChanged", new PermissionChangedPayload(p.code(), p.application(), change, by,
                        clock.instant())));
    }
}
