package vn.hsr.ticket.identity.shared.port;

/**
 * Ghi sự kiện vào {@code platform.outbox} cùng transaction nghiệp vụ (ADR-05). Phải gọi bên trong
 * {@link UnitOfWorkPort#execute}. Relay đẩy sang Kafka sau commit, at-least-once, consumer phải idempotent.
 */
public interface OutboxPort {

    void append(OutboxMessage message);

    /**
     * @param aggregateType loại aggregate, ví dụ {@code UserAccount}
     * @param aggregateId   id aggregate, cũng là khoá partition Kafka khi {@code partitionKey} null
     * @param topic         theo mẫu {@code <miền>.<thực thể>.<sự kiện>.v<N>}
     * @param eventType     tên sự kiện, ví dụ {@code UserRegistered}
     * @param payload       record sẽ được tuần tự hoá JSON. Không chứa PII thô (SĐT, email, họ tên)
     */
    record OutboxMessage(String aggregateType, String aggregateId, String topic, String eventType,
                         String partitionKey, Object payload) {

        public static OutboxMessage of(String aggregateType, String aggregateId, String topic,
                                       String eventType, Object payload) {
            return new OutboxMessage(aggregateType, aggregateId, topic, eventType, aggregateId, payload);
        }
    }
}
