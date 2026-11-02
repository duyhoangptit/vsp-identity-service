package vn.hsr.ticket.identity.policy.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.PolicyVersionView;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.PublishPolicyCommand;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;

/**
 * Quản lý policy theo tenant (CLAUDE.md mục 6, 8.2). Cần permission {@code identity.policy.manage}; công bố cần thêm
 * step-up ({@code auth_time} trong {@code stepUp.maxAge}) vì policy quyết định MFA và giới hạn phiên của cả realm.
 */
@RestController
@RequestMapping("/api/v1/admin/policies/{tenant}")
public class AdminPolicyController {

    private final PolicyAdminApi policies;
    private final AdminPermissionGuard guard;

    public AdminPolicyController(PolicyAdminApi policies, AdminPermissionGuard guard) {
        this.policies = policies;
        this.guard = guard;
    }

    @GetMapping
    public PolicyVersionView current(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant) {
        guard.require(jwt, AdminPermissionGuard.POLICY_MANAGE);
        return policies.current(tenant);
    }

    @GetMapping("/versions")
    public List<PolicyVersionView> history(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant) {
        guard.require(jwt, AdminPermissionGuard.POLICY_MANAGE);
        return policies.history(tenant);
    }

    @GetMapping("/versions/{version}")
    public PolicyVersionView version(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant,
                                     @PathVariable("version") int version) {
        guard.require(jwt, AdminPermissionGuard.POLICY_MANAGE);
        return policies.version(tenant, version);
    }

    @PutMapping
    public PolicyVersionView publish(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant,
                                     @Valid @RequestBody PublishBody body) {
        var caller = guard.requireRecent(jwt, AdminPermissionGuard.POLICY_MANAGE);
        return policies.publish(new PublishPolicyCommand(tenant, body.yaml(), body.expectedVersion(), caller));
    }

    /** @param expectedVersion version đang xem (từ {@code GET}), 0 nếu tenant chưa có policy */
    public record PublishBody(@NotBlank String yaml, @NotNull @PositiveOrZero Integer expectedVersion) {
    }
}
