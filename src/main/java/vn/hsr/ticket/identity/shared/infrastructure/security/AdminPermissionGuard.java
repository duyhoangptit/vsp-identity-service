package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.security.oauth2.jwt.Jwt;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Kiểm tra quyền quản trị theo vai trò hiện hành trong DB, không theo claim trong token (token chưa nhúng
 * {@code perms}), nên gán/thu hồi vai trò có hiệu lực ngay.
 */
public class AdminPermissionGuard {

    public static final String USER_MANAGE = "identity.user.manage";
    public static final String ROLE_APPROVE = "identity.role.approve";

    /** policy {@code stepUp.maxAge} của realm nhân viên (mục 6). TODO(policy-engine): đọc từ tenant_policy. */
    public static final Duration STEP_UP_MAX_AGE = Duration.ofMinutes(10);

    private final RbacApi rbac;
    private final Clock clock;

    public AdminPermissionGuard(RbacApi rbac, Clock clock) {
        this.rbac = rbac;
        this.clock = clock;
    }

    /** @return id người gọi, để làm {@code requestedBy}/{@code approverId}. */
    public UUID require(Jwt jwt, String permission) {
        UUID caller = UUID.fromString(jwt.getSubject());
        if (!rbac.permissionsOf(caller).contains(permission)) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        return caller;
    }

    /**
     * Như {@link #require} cho thao tác thay đổi quyền hoặc tài khoản (step-up {@code USER_ADMIN}): token phải được cấp
     * từ lần xác thực trong {@link #STEP_UP_MAX_AGE} gần nhất (claim {@code auth_time}), nếu không ném REAUTH_REQUIRED để
     * SPA gọi {@code POST /backoffice/v1/auth/step-up}. Kiểm quyền trước để người không có quyền nhận 403 IDN-4031.
     */
    public UUID requireRecent(Jwt jwt, String permission) {
        UUID caller = require(jwt, permission);
        Object authTime = jwt.getClaim("auth_time");
        if (!(authTime instanceof Number seconds)
                || Instant.ofEpochSecond(seconds.longValue()).plus(STEP_UP_MAX_AGE).isBefore(clock.instant())) {
            throw new DomainException(IdentityError.REAUTH_REQUIRED);
        }
        return caller;
    }
}
