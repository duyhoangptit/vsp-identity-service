package vn.hsr.ticket.identity.rbac.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi.Action;
import vn.hsr.ticket.identity.rbac.api.PermissionView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.rbac.api.RoleCatalogApi;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;

/**
 * Danh mục mã quyền và vai trò (spec 5.12, 5.13). Xem: {@code identity.role.manage} (mọi application) hoặc quyền gán
 * vai trò (chỉ application người gọi gán được). Ghi: {@code identity.role.manage} và step-up.
 */
@RestController
@RequestMapping("/api/v1/admin")
public class AdminRoleCatalogController {

    private final RoleCatalogApi catalog;
    private final RbacApi rbac;
    private final AppAccessApi appAccess;
    private final AdminPermissionGuard guard;

    public AdminRoleCatalogController(RoleCatalogApi catalog, RbacApi rbac, AppAccessApi appAccess,
                                      AdminPermissionGuard guard) {
        this.catalog = catalog;
        this.rbac = rbac;
        this.appAccess = appAccess;
        this.guard = guard;
    }

    @GetMapping("/permissions")
    public List<PermissionView> permissions(@AuthenticationPrincipal Jwt jwt,
                                            @RequestParam(value = "app", required = false) String app) {
        Set<String> visible = visibleApplications(jwt);
        return catalog.permissions(app).stream().filter(p -> visible == null || visible.contains(p.application()))
                .toList();
    }

    @PostMapping("/permissions")
    @ResponseStatus(HttpStatus.CREATED)
    public PermissionView createPermission(@AuthenticationPrincipal Jwt jwt,
                                           @Valid @RequestBody CreatePermissionBody body) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.ROLE_MANAGE);
        return catalog.createPermission(body.code(), body.descriptionVi(), caller);
    }

    @PatchMapping("/permissions/{code}")
    public PermissionView updatePermission(@AuthenticationPrincipal Jwt jwt, @PathVariable("code") String code,
                                           @Valid @RequestBody UpdatePermissionBody body) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.ROLE_MANAGE);
        return catalog.updatePermission(code, body.descriptionVi(), caller);
    }

    @DeleteMapping("/permissions/{code}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deletePermission(@AuthenticationPrincipal Jwt jwt, @PathVariable("code") String code) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.ROLE_MANAGE);
        catalog.deletePermission(code, caller);
    }

    /** null: mọi application (có {@code identity.role.manage}); khác: application người gọi gán được. */
    Set<String> visibleApplications(Jwt jwt) {
        UUID caller = guard.requireAny(jwt, AdminPermissionGuard.ROLE_MANAGE, AppAccessApi.GLOBAL_GRANT,
                AppAccessApi.APP_GRANT);
        if (rbac.permissionsOf(caller).contains(AdminPermissionGuard.ROLE_MANAGE)) {
            return null;
        }
        return appAccess.applications(caller, Action.GRANT);
    }

    public record CreatePermissionBody(@NotBlank @Size(max = 64) String code,
                                       @NotBlank @Size(max = 255) String descriptionVi) {
    }

    public record UpdatePermissionBody(@NotBlank @Size(max = 255) String descriptionVi) {
    }
}
