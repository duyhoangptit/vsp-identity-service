package vn.hsr.ticket.identity.policy.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.PolicyVersionView;
import vn.hsr.ticket.identity.policy.api.PolicyAdminApi.ProposePolicyCommand;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;

/**
 * Quản lý policy theo tenant với duyệt bốn mắt (CLAUDE.md mục 6, 8.2). Cần permission {@code identity.policy.manage};
 * đề xuất, duyệt, từ chối cần thêm step-up ({@code auth_time} trong {@code stepUp.maxAge}) vì policy quyết định MFA và
 * giới hạn phiên của cả realm. Người duyệt phải khác người đề xuất.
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

    /** Tạo bản chờ duyệt (DRAFT); chưa có hiệu lực cho tới khi người thứ hai duyệt. */
    @PostMapping("/versions")
    @ResponseStatus(HttpStatus.CREATED)
    public PolicyVersionView propose(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant,
                                     @Valid @RequestBody ProposeBody body) {
        var caller = guard.requireRecent(jwt, AdminPermissionGuard.POLICY_MANAGE);
        return policies.propose(new ProposePolicyCommand(tenant, body.yaml(), body.expectedVersion(), caller));
    }

    @PostMapping("/versions/{version}/approve")
    public PolicyVersionView approve(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant,
                                     @PathVariable("version") int version) {
        return policies.approve(tenant, version, guard.requireRecent(jwt, AdminPermissionGuard.POLICY_MANAGE));
    }

    /** Từ chối bản chờ duyệt; người đề xuất dùng để tự rút. */
    @PostMapping("/versions/{version}/reject")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void reject(@AuthenticationPrincipal Jwt jwt, @PathVariable("tenant") String tenant,
                       @PathVariable("version") int version) {
        policies.reject(tenant, version, guard.requireRecent(jwt, AdminPermissionGuard.POLICY_MANAGE));
    }

    /** @param expectedVersion version đang hiệu lực (từ {@code GET}), 0 nếu tenant chưa có policy */
    public record ProposeBody(@NotBlank String yaml, @NotNull @PositiveOrZero Integer expectedVersion) {
    }
}
