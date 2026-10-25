package vn.hsr.ticket.identity.shared.infrastructure.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Relay trên PostgreSQL thật (bảng phân vùng, CHECK của platform.outbox); Kafka là mock. Cần Docker. */
@Testcontainers
class OutboxRelayIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine");

    private static DataSource dataSource;
    private static JdbcClient jdbc;

    @SuppressWarnings("unchecked")
    private final KafkaTemplate<String, String> kafka = mock(KafkaTemplate.class);
    private final SimpleMeterRegistry meters = new SimpleMeterRegistry();
    private OutboxRelay relay;

    @BeforeAll
    static void migrate() throws Exception {
        dataSource = new DriverManagerDataSource(PG.getJdbcUrl(), PG.getUsername(), PG.getPassword());
        try (Connection c = dataSource.getConnection(); var st = c.createStatement()) {
            for (String file : new String[] {"V202610190001__platform_bootstrap.sql",
                    "V202610232200__platform_outbox_topic_allow_env_prefix.sql"}) {
                st.execute(Files.readString(Path.of("src/main/resources/db/migration/platform", file)));
            }
        }
        jdbc = JdbcClient.create(dataSource);
    }

    @BeforeEach
    void setUp() {
        jdbc.sql("DELETE FROM platform.outbox").update();
        relay = new OutboxRelay(jdbc, kafka, new TransactionTemplate(new DataSourceTransactionManager(dataSource)),
                "dev", meters);
    }

    private UUID insert(String topic, int attemptCount, String status) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO platform.outbox (id, aggregate_type, aggregate_id, event_type, topic, partition_key,
                                             payload, correlation_id, attempt_count, status)
                VALUES (:id, 'T', 'a', 'E', :topic, 'k', '{"x":1}'::jsonb, 'c', :attempts, :status)
                """).param("id", id).param("topic", topic).param("attempts", attemptCount).param("status", status)
                .update();
        return id;
    }

    private Map<String, Object> row(UUID id) {
        return jdbc.sql("SELECT status, attempt_count, next_attempt_at, last_error FROM platform.outbox WHERE id = :id")
                .param("id", id).query().singleRow();
    }

    @Test
    void gui_thanh_cong_vao_topic_co_tien_to_env_va_danh_dau_published() {
        UUID id = insert("identity.user.registered.v1", 0, "PENDING");
        when(kafka.send("dev.identity.user.registered.v1", "k", "{\"x\": 1}"))
                .thenReturn(CompletableFuture.completedFuture(null));

        relay.publishPending();

        assertThat(row(id)).containsEntry("status", "PUBLISHED");
        assertThat(meters.counter("identity_outbox_published_total").count()).isEqualTo(1);
    }

    @Test
    void mot_hang_loi_khong_lam_hong_hang_khac_trong_lo() {
        UUID bad = insert("identity.bad.topic.v1", 0, "PENDING");
        UUID good = insert("identity.user.registered.v1", 0, "PENDING");
        when(kafka.send(eq("dev.identity.bad.topic.v1"), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("broker lỗi")));
        when(kafka.send(eq("dev.identity.user.registered.v1"), anyString(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));

        relay.publishPending();

        assertThat(row(good)).containsEntry("status", "PUBLISHED");
        Map<String, Object> failed = row(bad);
        assertThat(failed).containsEntry("status", "FAILED").containsEntry("attempt_count", 1);
        assertThat((String) failed.get("last_error")).contains("broker lỗi");
        // Lần đầu chờ 10 giây rồi mới thử lại.
        Instant next = ((java.sql.Timestamp) failed.get("next_attempt_at")).toInstant();
        assertThat(next).isBetween(Instant.now().plusSeconds(5), Instant.now().plusSeconds(15));
    }

    @Test
    void send_nem_ngay_cung_chi_danh_dau_failed() {
        UUID id = insert("identity.user.registered.v1", 0, "PENDING");
        when(kafka.send(anyString(), anyString(), anyString())).thenThrow(new RuntimeException("metadata timeout"));

        relay.publishPending();

        assertThat(row(id)).containsEntry("status", "FAILED");
    }

    @Test
    void thoi_gian_cho_tang_gap_doi_va_co_tran() {
        UUID id = insert("identity.user.registered.v1", 10, "FAILED");
        when(kafka.send(anyString(), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("x")));

        relay.publishPending();

        // 10s * 2^10 vượt trần 15 phút.
        Instant next = ((java.sql.Timestamp) row(id).get("next_attempt_at")).toInstant();
        assertThat(next).isBetween(Instant.now().plus(Duration.ofMinutes(14)), Instant.now().plus(Duration.ofMinutes(16)));
    }

    @Test
    void qua_so_lan_thu_thi_dead_va_khong_lay_lai() {
        UUID id = insert("identity.user.registered.v1", OutboxRelay.MAX_ATTEMPTS - 1, "FAILED");
        when(kafka.send(anyString(), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("x")));

        relay.publishPending();

        assertThat(row(id)).containsEntry("status", "DEAD")
                .containsEntry("attempt_count", OutboxRelay.MAX_ATTEMPTS);
        assertThat(meters.counter("identity_outbox_dead_total").count()).isEqualTo(1);

        jdbc.sql("UPDATE platform.outbox SET next_attempt_at = NULL WHERE id = :id").param("id", id).update();
        relay.publishPending();
        verify(kafka, org.mockito.Mockito.times(1)).send(anyString(), anyString(), anyString());
    }

    @Test
    void hang_da_dat_tran_cua_check_van_khong_lam_vo_transaction() {
        // Dữ liệu cũ (relay bản trước) có thể đã ở 49-50 lần: UPDATE vẫn không vượt ck_outbox_attempt.
        UUID id = insert("identity.old.row.v1", 50, "FAILED");
        UUID other = insert("identity.user.registered.v1", 0, "PENDING");
        when(kafka.send(eq("dev.identity.old.row.v1"), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("x")));
        when(kafka.send(eq("dev.identity.user.registered.v1"), anyString(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));

        relay.publishPending();

        assertThat(row(id)).containsEntry("status", "DEAD");
        assertThat(row(other)).containsEntry("status", "PUBLISHED");
    }

    @Test
    void khong_co_hang_nao_thi_khong_goi_kafka() {
        relay.publishPending();

        verify(kafka, never()).send(anyString(), any(), any());
    }
}
