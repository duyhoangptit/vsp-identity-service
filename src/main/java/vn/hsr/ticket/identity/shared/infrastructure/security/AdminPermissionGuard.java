package vn.hsr.ticket.identity.shared.infrastructure.security;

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

    private final RbacApi rbac;

    public AdminPermissionGuard(RbacApi rbac) {
        this.rbac = rbac;
    }

    /** @return id người gọi, để làm {@code requestedBy}/{@code approverId}. */
    public UUID require(Jwt jwt, String permission) {
        UUID caller = UUID.fromString(jwt.getSubject());
        if (!rbac.permissionsOf(caller).contains(permission)) {
            throw new DomainException(IdentityError.FORBIDDEN);
        }
        return caller;
    }
}
