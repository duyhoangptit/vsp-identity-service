package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import java.util.UUID;
import org.springframework.security.oauth2.jwt.Jwt;
import vn.hsr.ticket.identity.policy.api.PolicyApi;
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
    public static final String POLICY_MANAGE = "identity.policy.manage";
    public static final String KEY_ROTATE = "identity.key.rotate";

    private final RbacApi rbac;
    private final PolicyApi policies;
    private final String staffTenant;
    private final Clock clock;

    public AdminPermissionGuard(RbacApi rbac, PolicyApi policies, String staffTenant, Clock clock) {
        this.rbac = rbac;
        this.policies = policies;
        this.staffTenant = staffTenant;
        this.clock = clock;
    }

    /** @return id người gọi, để làm {@code requestedBy}/{@code approverId}. */
    public UUID require(Jwt jwt, String permission) {
        return requireAny(jwt, permission);
    }

    /** Như {@link #require} nhưng chỉ cần có ít nhất một trong {@code permissions}. */
    public UUID requireAny(Jwt jwt, String... permissions) {
        UUID caller = UUID.fromString(jwt.getSubject());
        Set<String> held = rbac.permissionsOf(caller);
        if (Arrays.stream(permissions).noneMatch(held::contains)) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        return caller;
    }

    /**
     * Như {@link #require} cho thao tác thay đổi quyền hoặc tài khoản (step-up {@code USER_ADMIN}): token phải được cấp
     * từ lần xác thực trong {@code stepUp.maxAge} (policy realm nhân viên, mặc định 10 phút) gần nhất (claim {@code auth_time}), nếu không ném REAUTH_REQUIRED để
     * SPA gọi {@code POST /backoffice/v1/auth/step-up}. Kiểm quyền trước để người không có quyền nhận 403 IDN-4031.
     */
    public UUID requireRecent(Jwt jwt, String permission) {
        return requireRecentAny(jwt, permission);
    }

    /** Như {@link #requireRecent} nhưng chỉ cần có ít nhất một trong {@code permissions}. */
    public UUID requireRecentAny(Jwt jwt, String... permissions) {
        UUID caller = requireAny(jwt, permissions);
        Object authTime = jwt.getClaim("auth_time");
        if (!(authTime instanceof Number seconds)
                || Instant.ofEpochSecond(seconds.longValue()).plus(policies.forTenantCode(staffTenant).stepUp().maxAge()).isBefore(clock.instant())) {
            throw new DomainException(IdentityError.REAUTH_REQUIRED);
        }
        return caller;
    }
}
