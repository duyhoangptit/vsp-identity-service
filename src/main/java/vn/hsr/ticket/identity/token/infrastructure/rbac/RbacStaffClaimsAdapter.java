package vn.hsr.ticket.identity.token.infrastructure.rbac;

import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.token.domain.StaffClaims;
import vn.hsr.ticket.identity.token.domain.StaffClaimsPort;

/** Lấy claim nhân viên từ module rbac (chỉ qua {@code api}). */
public class RbacStaffClaimsAdapter implements StaffClaimsPort {

    private static final Logger LOG = LoggerFactory.getLogger(RbacStaffClaimsAdapter.class);
    /** Ngưỡng cảnh báo token phình (CLAUDE.md B.5.1); vượt ngưỡng vẫn cấp đủ, chỉ ghi log. */
    static final int PERMS_WARN_THRESHOLD = 200;

    private final RbacApi rbac;

    public RbacStaffClaimsAdapter(RbacApi rbac) {
        this.rbac = rbac;
    }

    @Override
    public StaffClaims claimsFor(UUID userId) {
        AuthzContextView context = rbac.authzContext(userId);
        var perms = context.permissions().stream().sorted().toList();
        if (perms.size() > PERMS_WARN_THRESHOLD) {
            LOG.warn("Token nhân viên mang {} permission (quá {}), userId={}", perms.size(), PERMS_WARN_THRESHOLD,
                    userId);
        }
        return new StaffClaims(context.roles().stream().map(AuthzContextView.RoleGrant::roleCode).toList(), perms,
                context.attrs());
    }
}
