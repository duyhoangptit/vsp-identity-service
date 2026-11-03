package vn.hsr.ticket.identity.rbac.infrastructure.scheduling;

import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.rbac.api.RbacApi;

/**
 * Job {@code identity_expire_role_request} (CLAUDE.md mục 3.4): yêu cầu gán vai trò nhạy cảm chờ duyệt quá
 * {@code identity.jobs.expire-role-request.ttl} (mặc định 7 ngày) chuyển sang EXPIRED. Một câu UPDATE có điều kiện
 * nên nhiều pod cùng chạy không đụng nhau. TODO(job-service): chuyển sang job-service (BC-19).
 */
public class RoleRequestExpiryJob {

    private static final Logger LOG = LoggerFactory.getLogger(RoleRequestExpiryJob.class);

    private final RbacApi rbac;
    private final Duration ttl;

    public RoleRequestExpiryJob(RbacApi rbac, Duration ttl) {
        this.rbac = rbac;
        this.ttl = ttl;
    }

    @Scheduled(fixedDelayString = "${identity.jobs.expire-role-request.check-ms:3600000}")
    public void run() {
        int expired = rbac.expirePendingRequests(ttl);
        if (expired > 0) {
            LOG.info("Hết hạn {} yêu cầu gán vai trò chờ duyệt quá {} giờ", expired, ttl.toHours());
        }
    }
}
