package vn.hsr.ticket.identity.rbac.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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
import vn.hsr.ticket.identity.rbac.api.AppAccessApi;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi.Action;
import vn.hsr.ticket.identity.rbac.api.ApplicationView;
import vn.hsr.ticket.identity.rbac.api.AssignRoleCommand;
import vn.hsr.ticket.identity.rbac.api.AssignmentOutcome;
import vn.hsr.ticket.identity.rbac.api.AssignmentRequestView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.rbac.api.RecertificationDueView;
import vn.hsr.ticket.identity.rbac.api.RoleView;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Quản trị vai trò của realm nhân viên (CLAUDE.md mục 8.2). Quyền kiểm theo vai trò hiện hành của người gọi
 * ({@link AdminPermissionGuard}), không theo claim trong token. Quyền {@code identity.user.manage}/{@code identity.role.approve}
 * (GLOBAL) hoặc {@code identity.app_access.grant}/{@code identity.app_access.approve} (trong phạm vi application) qua
 * cổng thô; phạm vi theo application của từng thao tác kiểm ở {@link AppAccessApi} (spec 5.2, 5.3).
 */
@RestController
@RequestMapping("/api/v1/admin")
public class AdminRbacController {

    private final RbacApi rbac;
    private final AppAccessApi appAccess;
    private final AdminPermissionGuard guard;
    private final vn.hsr.ticket.identity.shared.port.StaffRefPort staffRefs;
    private final String staffTenant;
    private final Duration recertifyEvery;

    public AdminRbacController(RbacApi rbac, AppAccessApi appAccess, AdminPermissionGuard guard,
                               vn.hsr.ticket.identity.shared.port.StaffRefPort staffRefs,
                               @Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
                               @Value("${identity.jobs.recertify-reminder.every:180d}") Duration recertifyEvery) {
        this.rbac = rbac;
        this.appAccess = appAccess;
        this.guard = guard;
        this.staffRefs = staffRefs;
        this.staffTenant = staffTenant;
        this.recertifyEvery = recertifyEvery;
    }

    @PutMapping("/users/{id}/roles")
    public AssignmentResponse assign(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                                     @Valid @RequestBody AssignBody body) {
        UUID caller = guard.requireRecentAny(jwt, AppAccessApi.GLOBAL_GRANT, AppAccessApi.APP_GRANT);
        guard.requireStaffTarget(userId);
        appAccess.requireForRole(caller, staffTenant, body.roleCode(), userId, Action.GRANT);
        AssignmentOutcome outcome = rbac.assign(
                new AssignRoleCommand(staffTenant, userId, body.roleCode(), body.scope(), caller, body.reason()));
        return new AssignmentResponse(outcome.active(), outcome.pendingRequestId());
    }

    @DeleteMapping("/users/{id}/roles/{roleCode}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                       @PathVariable("roleCode") String roleCode) {
        UUID caller = guard.requireRecentAny(jwt, AppAccessApi.GLOBAL_GRANT, AppAccessApi.APP_GRANT);
        guard.requireStaffTarget(userId);
        appAccess.requireForRole(caller, staffTenant, roleCode, userId, Action.REVOKE);
        rbac.revoke(staffTenant, userId, roleCode, caller);
    }

    /** Application người gọi gán hoặc duyệt được vai trò (ACTIVE), theo mã. */
    @GetMapping("/applications")
    public List<ApplicationView> applications(@AuthenticationPrincipal Jwt jwt) {
        UUID caller = guard.requireAny(jwt, AppAccessApi.GLOBAL_GRANT, AppAccessApi.APP_GRANT,
                AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
        Set<String> managed = new HashSet<>(appAccess.applications(caller, Action.GRANT));
        managed.addAll(appAccess.applications(caller, Action.APPROVE));
        return rbac.applications().stream().filter(a -> managed.contains(a.code())).toList();
    }

    /** Vai trò của các application người gọi gán được; {@code app} lọc thêm theo một application. */
    @GetMapping("/role-matrix")
    public List<RoleView> roleMatrix(@AuthenticationPrincipal Jwt jwt,
                                     @RequestParam(value = "app", required = false) String app) {
        UUID caller = guard.requireAny(jwt, AppAccessApi.GLOBAL_GRANT, AppAccessApi.APP_GRANT);
        Set<String> grantable = appAccess.applications(caller, Action.GRANT);
        return rbac.listRoles(staffTenant).stream()
                .filter(r -> grantable.contains(r.application()) && (app == null || app.equals(r.application())))
                .toList();
    }

    /** Mô phỏng "người này làm được X không" theo vai trò đang hiệu lực. */
    @PostMapping("/users/{id}/simulate")
    public SimulateResponse simulate(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                                     @Valid @RequestBody SimulateBody body) {
        guard.require(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        return new SimulateResponse(body.permission(), rbac.permissionsOf(userId).contains(body.permission()));
    }

    /**
     * {@code status=PENDING} (mặc định): hàng chờ của người duyệt, không giới hạn số dòng, chỉ application người gọi duyệt
     * được. Trạng thái khác: lịch sử, cần một trong bốn quyền gán/duyệt, chỉ application người gọi gán hoặc duyệt được,
     * {@code limit} 1..500 (mặc định 100). Kèm mã và tên nhân viên nên không cache.
     */
    @GetMapping("/role-assignments")
    public ResponseEntity<List<AssignmentRequestResponse>> requests(
            @AuthenticationPrincipal Jwt jwt,
            @RequestParam(value = "status", defaultValue = "PENDING") String status,
            @RequestParam(value = "userId", required = false) UUID userId,
            @RequestParam(value = "limit", required = false) Integer limit) {
        Set<String> visible;
        if ("PENDING".equals(status)) {
            UUID caller = guard.requireAny(jwt, AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
            visible = appAccess.applications(caller, Action.APPROVE);
        } else {
            UUID caller = guard.requireAny(jwt, AppAccessApi.GLOBAL_GRANT, AppAccessApi.APP_GRANT,
                    AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
            visible = new HashSet<>(appAccess.applications(caller, Action.GRANT));
            visible.addAll(appAccess.applications(caller, Action.APPROVE));
        }
        List<AssignmentRequestView> rows = rbac.requests(staffTenant,
                        new vn.hsr.ticket.identity.rbac.api.RequestQuery(status, userId, limit, Set.copyOf(visible)))
                .stream().filter(q -> visible.contains(q.application())).toList();
        Set<UUID> ids = new HashSet<>();
        rows.forEach(q -> {
            ids.add(q.userId());
            ids.add(q.requestedBy());
            if (q.approverId() != null) {
                ids.add(q.approverId());
            }
        });
        var refs = staffRefs.refs(ids);
        return noStore(rows.stream().map(q -> AssignmentRequestResponse.of(q, refs)).toList());
    }

    private static <T> ResponseEntity<T> noStore(T body) {
        return ResponseEntity.ok().cacheControl(org.springframework.http.CacheControl.noStore()).body(body);
    }

    @PostMapping("/role-assignments/{id}/approve")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void approve(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID requestId) {
        UUID caller = guard.requireRecentAny(jwt, AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
        appAccess.requireForRequest(caller, requestId, Action.APPROVE);
        rbac.approve(requestId, caller);
    }

    @PostMapping("/role-assignments/{id}/reject")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void reject(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID requestId) {
        UUID caller = guard.requireRecentAny(jwt, AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
        appAccess.requireForRequest(caller, requestId, Action.REJECT);
        rbac.reject(requestId, caller);
    }

    /** Vai trò nhạy cảm quá hạn rà soát (BR-242), cũ nhất trước, tối đa 500 dòng. */
    @GetMapping("/role-recertifications")
    public ResponseEntity<List<RecertificationResponse>> recertificationDue(@AuthenticationPrincipal Jwt jwt) {
        UUID caller = guard.requireAny(jwt, AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
        Set<String> approvable = appAccess.applications(caller, Action.APPROVE);
        List<RecertificationDueView> rows = rbac.recertificationDue(staffTenant, recertifyEvery, 500).stream()
                .filter(d -> approvable.contains(d.application())).toList();
        if (rows.isEmpty()) {
            return noStore(List.of());
        }
        Map<String, String> names = new java.util.HashMap<>();
        rbac.listRoles(staffTenant).forEach(r -> names.put(r.code(), r.nameVi()));
        Set<UUID> ids = new HashSet<>();
        rows.forEach(d -> {
            ids.add(d.userId());
            if (d.grantedByUserId() != null) {
                ids.add(d.grantedByUserId());
            }
        });
        var refs = staffRefs.refs(ids);
        return noStore(rows.stream().map(d -> RecertificationResponse.of(d, refs, names.get(d.roleCode()))).toList());
    }

    /** Xác nhận vai trò vẫn cần thiết; không tự rà soát quyền của chính mình. */
    @PostMapping("/users/{id}/roles/{roleCode}/recertify")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void recertify(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                          @PathVariable("roleCode") String roleCode) {
        UUID caller = guard.requireRecentAny(jwt, AppAccessApi.GLOBAL_APPROVE, AppAccessApi.APP_APPROVE);
        guard.requireStaffTarget(userId);
        appAccess.requireForRole(caller, staffTenant, roleCode, userId, Action.APPROVE);
        rbac.recertify(staffTenant, userId, roleCode, caller);
    }

    public record AssignBody(@NotBlank String roleCode, Map<String, Object> scope,
                             @jakarta.validation.constraints.Size(max = 500) String reason) {
    }

    public record AssignmentResponse(boolean active, UUID pendingRequestId) {
    }

    public record SimulateBody(@NotBlank String permission) {
    }

    public record SimulateResponse(String permission, boolean allowed) {
    }
}
