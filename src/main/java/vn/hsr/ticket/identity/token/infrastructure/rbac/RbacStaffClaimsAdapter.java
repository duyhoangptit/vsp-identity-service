package vn.hsr.ticket.identity.token.infrastructure.rbac;

import java.util.UUID;
import vn.hsr.ticket.identity.rbac.api.AuthzContextView;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.token.domain.StaffClaims;
import vn.hsr.ticket.identity.token.domain.StaffClaimsPort;

/** Lấy claim nhân viên từ module rbac (chỉ qua {@code api}). */
public class RbacStaffClaimsAdapter implements StaffClaimsPort {

    private final RbacApi rbac;

    public RbacStaffClaimsAdapter(RbacApi rbac) {
        this.rbac = rbac;
    }

    @Override
    public StaffClaims claimsFor(UUID userId) {
        AuthzContextView context = rbac.authzContext(userId);
        return new StaffClaims(context.roles().stream().map(AuthzContextView.RoleGrant::roleCode).toList(),
                context.permissions().stream().sorted().toList(), context.attrs());
    }
}
