package vn.hsr.ticket.identity.rbac.infrastructure.scheduling;

import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.rbac.api.RbacApi;

/**
 * Job {@code identity_recertify_reminder} (CLAUDE.md mục 3.4, BR-242): hằng tháng phát
 * {@code identity.role.recertification_due.v1} cho vai trò nhạy cảm (chạm tiền, quản trị) chưa được rà soát trong
 * {@code identity.jobs.recertify-reminder.every} (mặc định 180 ngày). Admin rà soát bằng
 * {@code POST /api/v1/admin/users/{id}/roles/{roleCode}/recertify}. Policy {@code lifecycle.recertifyEvery} chưa được
 * đọc. TODO(job-service): chuyển sang job-service (BC-19); chạy trong service thì mỗi pod phát một lượt nhắc
 * (consumer phải gộp trùng theo {@code userId} + {@code roleCode} + {@code dueAt}).
 */
public class RecertificationReminderJob {

    private static final Logger LOG = LoggerFactory.getLogger(RecertificationReminderJob.class);

    private final RbacApi rbac;
    private final String staffTenant;
    private final Duration every;
    private final int batchSize;

    public RecertificationReminderJob(RbacApi rbac, String staffTenant, Duration every, int batchSize) {
        this.rbac = rbac;
        this.staffTenant = staffTenant;
        this.every = every;
        this.batchSize = batchSize;
    }

    @Scheduled(cron = "${identity.jobs.recertify-reminder.cron:0 0 8 1 * *}", zone = "${identity.jobs.zone:Asia/Ho_Chi_Minh}")
    public void run() {
        int due = rbac.remindRecertification(staffTenant, every, batchSize);
        if (due > 0) {
            LOG.warn("{} vai trò nhạy cảm quá hạn rà soát {} ngày, đã phát nhắc", due, every.toDays());
        }
        if (due >= batchSize) {
            LOG.warn("Nhắc rà soát quyền: đủ {} vai trò một lượt, phần còn lại nhắc ở lượt sau", batchSize);
        }
    }
}
