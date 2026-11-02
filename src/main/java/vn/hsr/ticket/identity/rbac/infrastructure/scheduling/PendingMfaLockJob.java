package vn.hsr.ticket.identity.rbac.infrastructure.scheduling;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.policy.api.PolicyApi;
import vn.hsr.ticket.identity.rbac.api.RbacApi;

/**
 * Job {@code identity_mfa_deadline_lock} (CLAUDE.md mục 3.4): khoá vai trò nhạy cảm đã duyệt mà quá hạn
 * {@code roles.mfaSetupDeadline} (policy realm nhân viên, mặc định 7 ngày) vẫn chưa có phiên MFA.
 * TODO(job-service): baseline giao job cho job-service (BC-19) để chỉ một instance chạy; chạy trong service
 * thì nhiều pod có thể cùng khoá một dòng và phát trùng {@code role.revoked} (consumer idempotent).
 */
public class PendingMfaLockJob {

    private static final Logger LOG = LoggerFactory.getLogger(PendingMfaLockJob.class);

    private final RbacApi rbac;
    private final PolicyApi policies;
    private final String staffTenant;

    public PendingMfaLockJob(RbacApi rbac, PolicyApi policies, String staffTenant) {
        this.rbac = rbac;
        this.policies = policies;
        this.staffTenant = staffTenant;
    }

    @Scheduled(fixedDelayString = "${identity.rbac.pending-mfa-check-ms:3600000}")
    public void run() {
        int locked = rbac.lockExpiredPendingMfa(policies.forTenantCode(staffTenant).roles().mfaSetupDeadline());
        if (locked > 0) {
            LOG.warn("Khoá {} vai trò nhạy cảm quá hạn thiết lập MFA", locked);
        }
    }
}
