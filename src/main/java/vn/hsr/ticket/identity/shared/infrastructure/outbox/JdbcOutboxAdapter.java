package vn.hsr.ticket.identity.shared.infrastructure.outbox;

import java.time.Clock;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.shared.kernel.Ulid;
import vn.hsr.ticket.identity.shared.port.OutboxPort;

/** Ghi sự kiện vào platform.outbox trong transaction hiện tại. Relay đẩy Kafka là {@link OutboxRelay}. */
public class JdbcOutboxAdapter implements OutboxPort {

    private final JdbcClient jdbc;
    private final JsonMapper json;
    private final Clock clock;

    public JdbcOutboxAdapter(JdbcClient jdbc, JsonMapper json, Clock clock) {
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
    }

    @Override
    public void append(OutboxMessage m) {
        jdbc.sql("""
                INSERT INTO platform.outbox (aggregate_type, aggregate_id, event_type, topic, partition_key,
                                             payload, correlation_id)
                VALUES (:aggregateType, :aggregateId, :eventType, :topic, :partitionKey, CAST(:payload AS jsonb),
                        :correlationId)
                """)
                .param("aggregateType", m.aggregateType())
                .param("aggregateId", m.aggregateId())
                .param("eventType", m.eventType())
                .param("topic", m.topic())
                .param("partitionKey", m.partitionKey() == null ? m.aggregateId() : m.partitionKey())
                .param("payload", json.writeValueAsString(m.payload()))
                .param("correlationId", Ulid.toString(Ulid.next(clock)))
                .update();
    }
}
