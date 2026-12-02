package com.vsp.identity.account.infrastructure.web;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import com.vsp.identity.account.api.AccountApi;
import com.vsp.identity.account.api.StaffDisableReason;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;
import com.vsp.identity.shared.infrastructure.security.AdminPermissionGuard;

/**
 * Vô hiệu hoá và kích hoạt tài khoản (CLAUDE.md mục 8.2). Vô hiệu hoá thu hồi mọi phiên, hiệu lực ≤ 60 giây. Cần
 * step-up {@code USER_ADMIN} (xác thực trong 10 phút).
 */
@RestController
@RequestMapping("/api/v1/admin/users")
public class AdminAccountController {

    private final AccountApi accounts;
    private final AdminPermissionGuard guard;

    public AdminAccountController(AccountApi accounts, AdminPermissionGuard guard) {
        this.accounts = accounts;
        this.guard = guard;
    }

    @PostMapping("/{id}/disable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void disable(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                        @Valid @RequestBody DisableBody body) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        guard.requireNotLastManager(userId);
        Reason r = body.resolve();
        accounts.disable(userId, r.code(), r.note(), caller);
    }

    @PostMapping("/{id}/enable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void enable(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId) {
        UUID caller = guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        accounts.enable(userId, caller);
    }

    /**
     * {@code reasonCode} ({@link StaffDisableReason}, chọn được) kèm {@code note} (bắt buộc khi OTHER, tối đa 500 ký tự).
     * Không có {@code reasonCode} thì dùng {@code reason} văn bản tự do như trước (client cũ), không có ghi chú.
     */
    public record DisableBody(String reasonCode, @Size(max = StaffDisableReason.MAX_NOTE) String note,
                              @Size(max = 64) String reason) {

        Reason resolve() {
            String trimmedNote = note == null || note.isBlank() ? null : note.trim();
            if (reasonCode != null) {
                StaffDisableReason code = StaffDisableReason.parseSelectable(reasonCode);
                if (code.requiresNote() && trimmedNote == null) {
                    throw new DomainException(IdentityError.VALIDATION_FAILED, "Cần ghi chú khi chọn lý do Khác");
                }
                return new Reason(code.name(), trimmedNote);
            }
            if (reason == null || reason.isBlank()) {
                throw new DomainException(IdentityError.VALIDATION_FAILED, "Cần lý do khoá");
            }
            return new Reason(reason, null);
        }
    }

    record Reason(String code, String note) {
    }
}
