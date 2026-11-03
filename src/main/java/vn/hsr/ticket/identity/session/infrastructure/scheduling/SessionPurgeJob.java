package vn.hsr.ticket.identity.session.infrastructure.scheduling;

import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.session.api.SessionPurgeResult;

/**
 * Job {@code identity_session_purge} (CLAUDE.md mục 3.4, 02-DB §15): hằng ngày xoá phiên hết hạn quá
 * {@code identity.jobs.session-purge.retention} (mặc định 90 ngày) và xoá IP, user agent của phiên tạo quá
 * {@code anonymize-after} (mặc định 365 ngày). Lô xoá dùng {@code FOR UPDATE SKIP LOCKED} nên nhiều pod chạy cùng lúc
 * không chờ nhau. TODO(job-service): chuyển sang job-service (BC-19).
 */
public class SessionPurgeJob {

    private static final Logger LOG = LoggerFactory.getLogger(SessionPurgeJob.class);

    private final SessionApi sessions;
    private final Duration retention;
    private final Duration anonymizeAfter;
    private final int batchSize;
    private final int maxBatches;

    public SessionPurgeJob(SessionApi sessions, Duration retention, Duration anonymizeAfter, int batchSize,
                           int maxBatches) {
        this.sessions = sessions;
        this.retention = retention;
        this.anonymizeAfter = anonymizeAfter;
        this.batchSize = batchSize;
        this.maxBatches = maxBatches;
    }

    @Scheduled(cron = "${identity.jobs.session-purge.cron:0 0 3 * * *}", zone = "${identity.jobs.zone:Asia/Ho_Chi_Minh}")
    public void run() {
        SessionPurgeResult result = sessions.purge(retention, anonymizeAfter, batchSize, maxBatches);
        LOG.info("Dọn auth_session: xoá {} phiên, ẩn danh {} phiên", result.deleted(), result.anonymized());
        if (!result.complete()) {
            LOG.warn("Dọn auth_session dừng sau {} lô, phần còn lại chờ lượt sau", maxBatches);
        }
    }
}
