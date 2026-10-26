package vn.hsr.ticket.identity.rbac.infrastructure.scheduling;

import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.rbac.api.RbacApi;

/**
 * Job {@code identity_mfa_deadline_lock} (CLAUDE.md mục 3.4): khoá vai trò nhạy cảm đã duyệt mà quá hạn vẫn chưa có
 * phiên MFA. TODO(job-service): baseline giao job cho job-service (BC-19) để chỉ một instance chạy; chạy trong service
 * thì nhiều pod có thể cùng khoá một dòng và phát trùng {@code role.revoked} (consumer idempotent).
 * TODO(policy-engine): hạn lấy từ {@code roles.mfaSetupDeadline} của tenant_policy.
 */
public class PendingMfaLockJob {

    private static final Logger LOG = LoggerFactory.getLogger(PendingMfaLockJob.class);
    static final Duration MFA_SETUP_DEADLINE = Duration.ofDays(7);

    private final RbacApi rbac;

    public PendingMfaLockJob(RbacApi rbac) {
        this.rbac = rbac;
    }

    @Scheduled(fixedDelayString = "${identity.rbac.pending-mfa-check-ms:3600000}")
    public void run() {
        int locked = rbac.lockExpiredPendingMfa(MFA_SETUP_DEADLINE);
        if (locked > 0) {
            LOG.warn("Khoá {} vai trò nhạy cảm quá hạn thiết lập MFA", locked);
        }
    }
}
