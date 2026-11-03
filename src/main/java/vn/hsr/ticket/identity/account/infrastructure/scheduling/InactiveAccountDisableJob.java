package vn.hsr.ticket.identity.account.infrastructure.scheduling;

import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.account.api.AccountApi;
import vn.hsr.ticket.identity.shared.kernel.BatchResult;

/**
 * Job {@code identity_disable_inactive} (CLAUDE.md mục 3.4, BR-242): vô hiệu tài khoản nhân viên không đăng nhập
 * {@code identity.jobs.disable-inactive.inactive-for} (mặc định 90 ngày), thu hồi mọi phiên, phát
 * {@code identity.user.disabled.v1}. Chỉ realm nhân viên; khách hàng không bị vô hiệu vì không hoạt động.
 * Policy {@code lifecycle.disableAfterInactive} chưa được đọc (khối {@code lifecycle} chưa có trong policy engine).
 * TODO(job-service): chuyển sang job-service (BC-19); chạy trong service thì mỗi pod một lượt (an toàn: mỗi tài khoản
 * đọc lại và kiểm lại trong transaction, ghi có optimistic lock).
 */
public class InactiveAccountDisableJob {

    private static final Logger LOG = LoggerFactory.getLogger(InactiveAccountDisableJob.class);

    private final AccountApi accounts;
    private final String staffTenant;
    private final Duration inactiveFor;
    private final int batchSize;

    public InactiveAccountDisableJob(AccountApi accounts, String staffTenant, Duration inactiveFor, int batchSize) {
        this.accounts = accounts;
        this.staffTenant = staffTenant;
        this.inactiveFor = inactiveFor;
        this.batchSize = batchSize;
    }

    @Scheduled(cron = "${identity.jobs.disable-inactive.cron:0 30 2 * * *}", zone = "${identity.jobs.zone:Asia/Ho_Chi_Minh}")
    public void run() {
        BatchResult result = accounts.disableInactive(staffTenant, inactiveFor, batchSize);
        if (result.done() > 0) {
            LOG.warn("Vô hiệu {} tài khoản nhân viên không hoạt động quá {} ngày", result.done(), inactiveFor.toDays());
        }
        if (result.failed() > 0) {
            LOG.error("Vô hiệu tài khoản không hoạt động: {} tài khoản lỗi, lượt sau thử lại", result.failed());
        }
        if (result.done() + result.failed() >= batchSize) {
            LOG.warn("Vô hiệu tài khoản không hoạt động: đủ {} tài khoản một lượt, phần còn lại chờ lượt sau", batchSize);
        }
    }
}
