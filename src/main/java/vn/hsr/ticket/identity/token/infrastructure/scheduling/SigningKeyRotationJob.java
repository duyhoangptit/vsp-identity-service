package vn.hsr.ticket.identity.token.infrastructure.scheduling;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import vn.hsr.ticket.identity.token.api.SigningKeyAdminApi;

/**
 * Job {@code identity_signing_key_rotate} (CLAUDE.md mục 3.4, 5.4): mỗi phút chuyển trạng thái khoá ký, tự xoay khoá quá
 * tuổi, và tạo khoá đầu tiên cho realm mới. Chạy song song nhiều pod an toàn (khoá dòng, chỉ mục duy nhất).
 * TODO(job-service): chuyển sang job-service (BC-19).
 */
public class SigningKeyRotationJob {

    private static final Logger LOG = LoggerFactory.getLogger(SigningKeyRotationJob.class);

    private final SigningKeyAdminApi keys;

    public SigningKeyRotationJob(SigningKeyAdminApi keys) {
        this.keys = keys;
    }

    @Scheduled(initialDelay = 0, fixedDelayString = "${identity.signing.check-ms:60000}")
    public void run() {
        for (var failure : keys.advanceAll()) {
            // Ghi kèm stack trace: lỗi DB hay lỗi lập trình không có log nào khác (lỗi Vault có thêm log ở adapter).
            LOG.error("Không chuyển trạng thái được khoá ký của realm {}", failure.tenant(), failure.cause());
        }
    }
}
