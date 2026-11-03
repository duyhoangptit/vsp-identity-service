package vn.hsr.ticket.identity.rbac.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.api.AssignmentOutcome;
import vn.hsr.ticket.identity.rbac.api.AssignmentRequestView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.rbac.api.RecertificationDueView;
import vn.hsr.ticket.identity.rbac.api.RoleView;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;

/**
 * Quản trị vai trò của realm nhân viên (CLAUDE.md mục 8.2). Quyền kiểm theo vai trò hiện hành của người gọi
 * ({@link AdminPermissionGuard}), không theo claim trong token.
 */
@RestController
@RequestMapping("/api/v1/admin")
public class AdminRbacController {

    private final RbacApi rbac;
    private final AdminPermissionGuard guard;
    private final String staffTenant;
    private final Duration recertifyEvery;

    public AdminRbacController(RbacApi rbac, AdminPermissionGuard guard,
                               @Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
                               @Value("${identity.jobs.recertify-reminder.every:180d}") Duration recertifyEvery) {
        this.rbac = rbac;
        this.guard = guard;
        this.staffTenant = staffTenant;
        this.recertifyEvery = recertifyEvery;
    }

    @PutMapping("/users/{id}/roles")
    public AssignmentResponse assign(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                                     @Valid @RequestBody AssignBody body) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        AssignmentOutcome outcome = rbac.assign(
                new AssignRoleCommand(staffTenant, userId, body.roleCode(), body.scope(), caller));
        return new AssignmentResponse(outcome.active(), outcome.pendingRequestId());
    }

    @DeleteMapping("/users/{id}/roles/{roleCode}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                       @PathVariable("roleCode") String roleCode) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        rbac.revoke(staffTenant, userId, roleCode, caller);
    }

    @GetMapping("/role-matrix")
    public List<RoleView> roleMatrix(@AuthenticationPrincipal Jwt jwt) {
        guard.require(jwt, AdminPermissionGuard.USER_MANAGE);
        return rbac.listRoles(staffTenant);
    }

    /** Mô phỏng "người này làm được X không" theo vai trò đang hiệu lực. */
    @PostMapping("/users/{id}/simulate")
    public SimulateResponse simulate(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                                     @Valid @RequestBody SimulateBody body) {
        guard.require(jwt, AdminPermissionGuard.USER_MANAGE);
        return new SimulateResponse(body.permission(), rbac.permissionsOf(userId).contains(body.permission()));
    }

    @GetMapping("/role-assignments")
    public List<AssignmentRequestView> pending(@AuthenticationPrincipal Jwt jwt,
                                               @RequestParam(value = "status", defaultValue = "PENDING") String status) {
        guard.require(jwt, AdminPermissionGuard.ROLE_APPROVE);
        if (!"PENDING".equals(status)) {
            throw new vn.hsr.ticket.identity.shared.kernel.DomainException(
                    vn.hsr.ticket.identity.shared.kernel.IdentityError.VALIDATION_FAILED);
        }
        return rbac.pendingRequests(staffTenant);
    }

    @PostMapping("/role-assignments/{id}/approve")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void approve(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID requestId) {
        rbac.approve(requestId, guard.requireRecent(jwt, AdminPermissionGuard.ROLE_APPROVE));
    }

    @PostMapping("/role-assignments/{id}/reject")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void reject(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID requestId) {
        rbac.reject(requestId, guard.requireRecent(jwt, AdminPermissionGuard.ROLE_APPROVE));
    }

    /** Vai trò nhạy cảm quá hạn rà soát (BR-242), cũ nhất trước, tối đa 500 dòng. */
    @GetMapping("/role-recertifications")
    public List<RecertificationDueView> recertificationDue(@AuthenticationPrincipal Jwt jwt) {
        guard.require(jwt, AdminPermissionGuard.ROLE_APPROVE);
        return rbac.recertificationDue(staffTenant, recertifyEvery, 500);
    }

    /** Xác nhận vai trò vẫn cần thiết; không tự rà soát quyền của chính mình. */
    @PostMapping("/users/{id}/roles/{roleCode}/recertify")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void recertify(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                          @PathVariable("roleCode") String roleCode) {
        rbac.recertify(staffTenant, userId, roleCode, guard.requireRecent(jwt, AdminPermissionGuard.ROLE_APPROVE));
    }

    public record AssignBody(@NotBlank String roleCode, Map<String, Object> scope) {
    }

    public record AssignmentResponse(boolean active, UUID pendingRequestId) {
    }

    public record SimulateBody(@NotBlank String permission) {
    }

    public record SimulateResponse(String permission, boolean allowed) {
    }
}
