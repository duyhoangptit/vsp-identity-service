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
import vn.hsr.ticket.identity.rbac.domain.RoleRepository;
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

    private final RoleRepository roles;
    private final PermissionRepository permissions;
    private final RbacRepository assignments;
    private final ApplicationRepository applications;
    private final TenantApi tenants;
    private final GroupMappingPort groupMappings;
    private final OutboxPort outbox;
    private final UnitOfWorkPort unitOfWork;
    private final Clock clock;

    public RoleCatalogService(RoleRepository roles, PermissionRepository permissions, RbacRepository assignments,
                              ApplicationRepository applications, TenantApi tenants, GroupMappingPort groupMappings,
                              OutboxPort outbox, UnitOfWorkPort unitOfWork, Clock clock) {
        this.roles = roles;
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
