package vn.hsr.ticket.identity.session.infrastructure.policy;

import java.time.Duration;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.session.domain.SessionPolicy;
import vn.hsr.ticket.identity.session.domain.SessionPolicyPort;

/**
 * Chính sách phiên theo loại realm, đúng giá trị mục 6: nhân viên tối đa 3 phiên, idle 30 phút; khách tối đa 5 phiên,
 * không giới hạn idle (refresh token 30 ngày trượt).
 * TODO(policy-engine): đọc {@code session.maxActivePerUser}, {@code session.idleTtl} từ tenant_policy YAML.
 */
public class RealmSessionPolicyAdapter implements SessionPolicyPort {

    static final SessionPolicy STAFF = new SessionPolicy(3, Duration.ofMinutes(30));
    static final SessionPolicy DEFAULT = new SessionPolicy(5, null);

    private final TenantApi tenants;

    public RealmSessionPolicyAdapter(TenantApi tenants) {
        this.tenants = tenants;
    }

    @Override
    public SessionPolicy forTenant(int tenantId) {
        return "STAFF".equals(tenants.requireById(tenantId).realmType()) ? STAFF : DEFAULT;
    }
}
