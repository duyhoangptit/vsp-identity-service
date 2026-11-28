package vn.hsr.ticket.identity.staffbroker.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.rbac.api.AppAccessApi;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;
import vn.hsr.ticket.identity.staffbroker.api.StaffDirectoryApi;
import vn.hsr.ticket.identity.staffbroker.api.StaffDirectoryApi.ProvisionStaffCommand;
import vn.hsr.ticket.identity.staffbroker.api.StaffDirectoryApi.StaffPage;

/**
 * Tìm kiếm và tạo trước nhân viên (CLAUDE.md mục 8.2), theo vai trò hiện hành trong DB: tìm cần
 * {@code identity.user.manage} hoặc {@code identity.staff.view}, tạo cần {@code identity.user.manage}. Phản hồi có tên
 * nhân viên đã giải mã nên không cache.
 */
@RestController
@RequestMapping("/api/v1/admin/users")
public class AdminStaffController {

    private final StaffDirectoryApi directory;
    private final AdminPermissionGuard guard;

    public AdminStaffController(StaffDirectoryApi directory, AdminPermissionGuard guard) {
        this.directory = directory;
        this.guard = guard;
    }

    @GetMapping
    public ResponseEntity<StaffPage> search(@AuthenticationPrincipal Jwt jwt,
                                            @RequestParam(value = "q", required = false) String q,
                                            @RequestParam(value = "page", defaultValue = "0") int page,
                                            @RequestParam(value = "size", defaultValue = "20") int size,
                                            @RequestParam(value = "status", required = false) String status,
                                            @RequestParam(value = "roleCode", required = false) String roleCode,
                                            @RequestParam(value = "app", required = false) String app,
                                            @RequestParam(value = "ssoLinked", required = false) Boolean ssoLinked) {
        guard.requireAny(jwt, AdminPermissionGuard.USER_MANAGE, AppAccessApi.STAFF_VIEW);
        var filter = new StaffDirectoryApi.StaffFilter(status, roleCode, app, ssoLinked);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(directory.search(q, filter, page, size));
    }

    /** Chi tiết nhân viên: cần {@code identity.user.manage}, chỉ realm nhân viên, không cache (có tên đã giải mã). */
    @GetMapping("/{id}")
    public ResponseEntity<StaffDirectoryApi.StaffDetail> detail(@AuthenticationPrincipal Jwt jwt,
                                                               @org.springframework.web.bind.annotation.PathVariable("id")
                                                               UUID userId) {
        guard.require(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(directory.detail(userId));
    }

    @PostMapping
    public ResponseEntity<ProvisionedResponse> provision(@AuthenticationPrincipal Jwt jwt,
                                                         @Valid @RequestBody ProvisionBody body) {
        UUID admin = guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        UUID userId = directory.provision(new ProvisionStaffCommand(body.employeeCode(), body.displayName(),
                body.departmentCode(), admin));
        return ResponseEntity.status(HttpStatus.CREATED).body(new ProvisionedResponse(userId, "PENDING"));
    }

    public record ProvisionBody(@NotBlank @Size(max = 32) String employeeCode,
                                @NotBlank @Size(max = 150) String displayName,
                                @Size(max = 32) String departmentCode) {

        @Override
        public String toString() {
            return "ProvisionBody[employeeCode=" + employeeCode + "]";
        }
    }

    public record ProvisionedResponse(UUID userId, String status) {
    }
}
