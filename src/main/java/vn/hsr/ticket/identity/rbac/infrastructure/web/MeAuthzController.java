package vn.hsr.ticket.identity.rbac.infrastructure.web;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView.RoleGrant;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Quyền hiện hành của chính nhân viên đang đăng nhập trong một application (CLAUDE.md mục 8.1). Đọc DB nên mới hơn claim
 * {@code perms} của token. Chỉ nhận token realm nhân viên.
 */
@RestController
@RequestMapping("/api/v1/me/authz")
public class MeAuthzController {

    private final RbacApi rbac;
    private final TenantApi tenants;
    private final String staffTenant;

    public MeAuthzController(RbacApi rbac, TenantApi tenants,
                             @Value("${identity.staff-tenant:ticket-staff}") String staffTenant) {
        this.rbac = rbac;
        this.tenants = tenants;
        this.staffTenant = staffTenant;
    }

    @GetMapping
    public ResponseEntity<AuthzResponse> authz(@AuthenticationPrincipal Jwt jwt, @RequestParam("app") String app) {
        String staffIssuer = tenants.requireByCode(staffTenant).issuer();
        if (jwt.getIssuer() == null || !staffIssuer.equals(jwt.getIssuer().toString())) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        AuthzContextView context = rbac.authzContext(UUID.fromString(jwt.getSubject()));
        List<RoleGrant> grants = context.roles().stream().filter(g -> app.equals(g.application())).toList();
        TreeSet<String> permissions = new TreeSet<>();
        Map<String, TreeSet<String>> merged = new TreeMap<>();
        for (RoleGrant grant : grants) {
            permissions.addAll(grant.permissions());
            grant.scope().forEach((key, values) -> merged.computeIfAbsent(key, k -> new TreeSet<>()).addAll(values));
        }
        Map<String, List<String>> scope = new TreeMap<>();
        merged.forEach((key, values) -> scope.put(key, List.copyOf(values)));
        List<String> roles = grants.stream().map(RoleGrant::roleCode).sorted().toList();
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(new AuthzResponse(app, roles, List.copyOf(permissions), scope));
    }

    public record AuthzResponse(String application, List<String> roles, List<String> permissions,
                                Map<String, List<String>> scope) {
    }
}
