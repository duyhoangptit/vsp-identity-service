package vn.hsr.ticket.identity.shared.infrastructure.outbox;

import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.support.TransactionTemplate;
import vn.hsr.ticket.identity.shared.kernel.Topics;

/**
 * Đẩy outbox sang Kafka at-least-once, vào topic {@code <env>.<topic logic>} (consumer phải idempotent). Dùng SKIP LOCKED để nhiều instance không giẫm nhau.
 * TODO(job-service): baseline giao relay cho job-service dùng chung; bản này chạy trong service để chạy độc lập.
 */
public class OutboxRelay {

    private static final Logger LOG = LoggerFactory.getLogger(OutboxRelay.class);
    private static final int BATCH = 100;

    private final JdbcClient jdbc;
    private final KafkaTemplate<String, String> kafka;
    private final TransactionTemplate tx;
    private final String env;

    /** @param env tiền tố môi trường ghép trước topic logic lưu trong outbox ({@link Topics#qualified}) */
    public OutboxRelay(JdbcClient jdbc, KafkaTemplate<String, String> kafka, TransactionTemplate tx, String env) {
        this.jdbc = jdbc;
        this.kafka = kafka;
        this.tx = tx;
        this.env = Topics.requireEnv(env);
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
            for (Map<String, Object> row : rows) {
                try {
                    kafka.send(Topics.qualified(env, (String) row.get("topic")), (String) row.get("partition_key"),
                            (String) row.get("payload")).get(10, TimeUnit.SECONDS);
                    jdbc.sql("UPDATE platform.outbox SET status='PUBLISHED', published_at=now() "
                            + "WHERE id=:id AND created_at=:createdAt")
                            .param("id", row.get("id")).param("createdAt", row.get("created_at")).update();
                } catch (Exception e) {
                    LOG.warn("Đẩy outbox lỗi, sẽ thử lại: id={} topic={}", row.get("id"), row.get("topic"), e);
                    jdbc.sql("UPDATE platform.outbox SET status='FAILED', attempt_count=attempt_count+1, "
                            + "next_attempt_at=now() + interval '10 seconds', last_error=:err "
                            + "WHERE id=:id AND created_at=:createdAt")
                            .param("err", String.valueOf(e.getMessage()))
                            .param("id", row.get("id")).param("createdAt", row.get("created_at")).update();
                }
            }
        });
    }
}
