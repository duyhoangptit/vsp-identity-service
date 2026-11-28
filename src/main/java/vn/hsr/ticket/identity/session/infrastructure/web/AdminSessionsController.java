package vn.hsr.ticket.identity.session.infrastructure.web;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionView;
import vn.hsr.ticket.identity.shared.infrastructure.security.AdminPermissionGuard;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Phiên đăng nhập của một nhân viên cho admin (spec 5.8): xem cần {@code identity.user.manage}, thu hồi cần thêm
 * step-up. Chỉ realm nhân viên. Không trả IP, user agent.
 */
@RestController
@RequestMapping("/api/v1/admin/users/{id}/sessions")
public class AdminSessionsController {

    static final String REASON = "ADMIN";

    private final SessionApi sessions;
    private final AdminPermissionGuard guard;

    public AdminSessionsController(SessionApi sessions, AdminPermissionGuard guard) {
        this.sessions = sessions;
        this.guard = guard;
    }

    @GetMapping
    public ResponseEntity<List<StaffSessionResponse>> list(@AuthenticationPrincipal Jwt jwt,
                                                           @PathVariable("id") UUID userId) {
        guard.require(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(sessions.listActive(userId).stream().map(StaffSessionResponse::of).toList());
    }

    /** Phiên không thuộc người này: 404. Đã thu hồi, hết hạn hoặc không tồn tại: 204 (idempotent). */
    @DeleteMapping("/{sid}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId,
                       @PathVariable("sid") UUID sessionId) {
        guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        var session = sessions.findActive(sessionId);
        if (session.isEmpty()) {
            return;
        }
        if (!session.get().userId().equals(userId)) {
            throw new DomainException(IdentityError.NOT_FOUND, "Không tìm thấy phiên");
        }
        sessions.revoke(sessionId, REASON);
    }

    /** Thu hồi mọi phiên (kèm mốc theo người dùng), không vô hiệu tài khoản. */
    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revokeAll(@AuthenticationPrincipal Jwt jwt, @PathVariable("id") UUID userId) {
        guard.requireRecent(jwt, AdminPermissionGuard.USER_MANAGE);
        guard.requireStaffTarget(userId);
        sessions.revokeAll(userId, REASON);
    }

    /** {@code deviceRef}: metadata client tự khai. */
    public record StaffSessionResponse(UUID sessionId, String channel, List<String> authMethods, int authLevel,
                                       Instant createdAt, Instant authenticatedAt, Instant expiresAt,
                                       String deviceRef) {

        static StaffSessionResponse of(SessionView s) {
            return new StaffSessionResponse(s.id(), s.channel(), s.authMethods(), s.authLevel(), s.createdAt(),
                    s.authenticatedAt(), s.expiresAt(), s.deviceRef());
        }
    }
}
