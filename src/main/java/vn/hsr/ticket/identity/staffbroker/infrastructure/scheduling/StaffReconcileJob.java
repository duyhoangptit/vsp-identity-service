package vn.hsr.ticket.identity.staffbroker.infrastructure.scheduling;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.staffbroker.api.StaffReconcileApi;
import vn.hsr.ticket.identity.staffbroker.api.StaffReconcileApi.StaffReconcileResult;

/**
 * Job {@code identity_staff_reconcile} (CLAUDE.md mục 3.4): hằng đêm vô hiệu nhân viên mà authentik đã khoá hoặc xoá,
 * phòng khi lỡ back-channel logout. Chỉ chạy khi {@code identity.sso.reconcile.enabled=true}. Lượt bị dừng vì ngưỡng
 * an toàn hoặc lỗi đọc authentik thì log ERROR, không vô hiệu ai. TODO(job-service): chuyển sang job-service (BC-19);
 * chạy trong service thì mỗi pod gọi authentik một lượt.
 */
public class StaffReconcileJob {

    private static final Logger LOG = LoggerFactory.getLogger(StaffReconcileJob.class);

    private final StaffReconcileApi reconcile;

    public StaffReconcileJob(StaffReconcileApi reconcile) {
        this.reconcile = reconcile;
    }

    @Scheduled(cron = "${identity.sso.reconcile.cron:0 0 1 * * *}", zone = "${identity.jobs.zone:Asia/Ho_Chi_Minh}")
    public void run() {
        StaffReconcileResult result;
        try {
            result = reconcile.reconcile();
        } catch (RuntimeException e) {
            LOG.error("Đối chiếu nhân viên với authentik lỗi: {}", e.getMessage());
            return;
        }
        if (result.abortedReason() != null) {
            LOG.error("Đối chiếu nhân viên với authentik dừng, không vô hiệu ai: {}", result.abortedReason());
            return;
        }
        LOG.info("Đối chiếu nhân viên với authentik: xét {} tài khoản, vô hiệu {}", result.checked(),
                result.disabled());
        if (result.failed() > 0) {
            LOG.error("Đối chiếu nhân viên với authentik: {} tài khoản vô hiệu lỗi, lượt sau thử lại", result.failed());
        }
    }
}
