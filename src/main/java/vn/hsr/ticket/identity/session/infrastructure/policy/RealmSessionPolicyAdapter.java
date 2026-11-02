package vn.hsr.ticket.identity.session.infrastructure.policy;

import vn.hsr.ticket.identity.policy.api.PolicyApi;
import vn.hsr.ticket.identity.policy.api.TenantPolicy;
import vn.hsr.ticket.identity.session.domain.SessionPolicy;
import vn.hsr.ticket.identity.session.domain.SessionPolicyPort;

/**
 * Chính sách phiên lấy từ policy của tenant ({@code session.maxActivePerUser}, {@code session.idleTtl}, mục 6). Mặc
 * định: nhân viên tối đa 3 phiên, idle 30 phút; khách tối đa 5 phiên, không giới hạn idle.
 */
public class RealmSessionPolicyAdapter implements SessionPolicyPort {

    private final PolicyApi policies;

    public RealmSessionPolicyAdapter(PolicyApi policies) {
        this.policies = policies;
    }

    @Override
    public SessionPolicy forTenant(int tenantId) {
        TenantPolicy.Session session = policies.forTenant(tenantId).session();
        return new SessionPolicy(session.maxActivePerUser(), session.idleTtl());
    }
}
