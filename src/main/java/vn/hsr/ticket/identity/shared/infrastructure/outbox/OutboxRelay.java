package vn.hsr.ticket.identity.shared.infrastructure.outbox;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.support.TransactionTemplate;
import vn.hsr.ticket.identity.shared.kernel.Topics;

/**
 * Đẩy outbox sang Kafka at-least-once, vào topic {@code <env>.<topic logic>} (consumer phải idempotent). Dùng SKIP
 * LOCKED để nhiều instance không giẫm nhau.
 * <p>
 * Lỗi của một hàng không làm hỏng cả lô: hàng lỗi chuyển {@code FAILED} và thử lại sau thời gian chờ tăng gấp đôi
 * (có trần), quá {@link #MAX_ATTEMPTS} lần thì chuyển {@code DEAD} và không được lấy lại nữa (cần người xử lý).
 * Cả lô được gửi song song rồi mới chờ kết quả, nên transaction giữ khoá tối đa khoảng {@link #SEND_TIMEOUT}.
 * TODO(job-service): baseline giao relay cho job-service dùng chung; bản này chạy trong service để chạy độc lập.
 */
public class OutboxRelay {

    private static final Logger LOG = LoggerFactory.getLogger(OutboxRelay.class);
    private static final int BATCH = 100;
    /** Phải nhỏ hơn trần 50 của {@code ck_outbox_attempt}. */
    static final int MAX_ATTEMPTS = 20;
    static final Duration SEND_TIMEOUT = Duration.ofSeconds(10);
    static final Duration BASE_BACKOFF = Duration.ofSeconds(10);
    static final Duration MAX_BACKOFF = Duration.ofMinutes(15);

    private final JdbcClient jdbc;
    private final KafkaTemplate<String, String> kafka;
    private final TransactionTemplate tx;
    private final String env;
    private final Counter published;
    private final Counter failed;
    private final Counter dead;

    /** @param env tiền tố môi trường ghép trước topic logic lưu trong outbox ({@link Topics#qualified}) */
    public OutboxRelay(JdbcClient jdbc, KafkaTemplate<String, String> kafka, TransactionTemplate tx, String env,
                       MeterRegistry meters) {
        this.jdbc = jdbc;
        this.kafka = kafka;
        this.tx = tx;
        this.env = Topics.requireEnv(env);
        this.published = meters.counter("identity_outbox_published_total");
        this.failed = meters.counter("identity_outbox_failed_total");
        this.dead = meters.counter("identity_outbox_dead_total");
    }

    @Scheduled(fixedDelayString = "${identity.outbox.poll-ms:500}")
    public void publishPending() {
        tx.executeWithoutResult(status -> {
            List<Map<String, Object>> rows = jdbc.sql("""
                    SELECT id, created_at, topic, partition_key, CAST(payload AS text) AS payload
                    FROM platform.outbox
                    WHERE status IN ('PENDING','FAILED') AND (next_attempt_at IS NULL OR next_attempt_at <= now())
                    ORDER BY created_at, id
                    LIMIT :limit
                    FOR UPDATE SKIP LOCKED
                    """).param("limit", BATCH).query().listOfRows();
            List<CompletableFuture<?>> sends = new ArrayList<>(rows.size());
            for (Map<String, Object> row : rows) {
                sends.add(send(row));
            }
            long deadline = System.nanoTime() + SEND_TIMEOUT.toNanos();
            for (int i = 0; i < rows.size(); i++) {
                Map<String, Object> row = rows.get(i);
                try {
                    sends.get(i).get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                    markPublished(row);
                } catch (Exception e) {
                    if (e instanceof InterruptedException) {
                        Thread.currentThread().interrupt();
                    }
                    markFailed(row, e);
                }
            }
        });
    }

    private CompletableFuture<?> send(Map<String, Object> row) {
        try {
            return kafka.send(Topics.qualified(env, (String) row.get("topic")), (String) row.get("partition_key"),
                    (String) row.get("payload"));
        } catch (RuntimeException e) {
            // send() có thể ném ngay (vd không lấy được metadata trong max.block.ms): coi như gửi lỗi.
            return CompletableFuture.failedFuture(e);
        }
    }

    private void markPublished(Map<String, Object> row) {
        jdbc.sql("UPDATE platform.outbox SET status='PUBLISHED', published_at=now() "
                        + "WHERE id=:id AND created_at=:createdAt")
                .param("id", row.get("id")).param("createdAt", row.get("created_at")).update();
        published.increment();
    }

    /**
     * Không bao giờ vượt {@code ck_outbox_attempt}: nếu câu UPDATE này ném lỗi thì cả transaction rollback và các
     * hàng đã gửi thành công trong lô bị gửi lại.
     */
    private void markFailed(Map<String, Object> row, Exception e) {
        String newStatus = jdbc.sql("""
                        UPDATE platform.outbox
                        SET status = CASE WHEN attempt_count + 1 >= :max THEN 'DEAD' ELSE 'FAILED' END,
                            attempt_count = LEAST(attempt_count + 1, :max),
                            next_attempt_at = now() + make_interval(secs => LEAST(:base * power(2, attempt_count), :cap)),
                            last_error = left(:err, 500)
                        WHERE id = :id AND created_at = :createdAt
                        RETURNING status
                        """)
                .param("max", MAX_ATTEMPTS)
                .param("base", (double) BASE_BACKOFF.toSeconds())
                .param("cap", (double) MAX_BACKOFF.toSeconds())
                .param("err", errorText(e))
                .param("id", row.get("id")).param("createdAt", row.get("created_at"))
                .query(String.class).single();
        if ("DEAD".equals(newStatus)) {
            dead.increment();
            LOG.error("Outbox quá {} lần thử, chuyển DEAD, cần xử lý tay: id={} topic={}", MAX_ATTEMPTS,
                    row.get("id"), row.get("topic"), e);
        } else {
            failed.increment();
            LOG.warn("Đẩy outbox lỗi, sẽ thử lại: id={} topic={}", row.get("id"), row.get("topic"), e);
        }
    }

    /** Chỉ tên lớp và thông điệp lỗi của Kafka/hạ tầng; payload không bao giờ được ghi vào đây. */
    private static String errorText(Exception e) {
        Throwable cause = e.getCause() != null ? e.getCause() : e;
        return cause.getClass().getSimpleName() + ": " + cause.getMessage();
    }
}
