package vn.hsr.ticket.identity.account.infrastructure.messaging;

import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.account.api.AccountErasureApi;

/**
 * Nghe {@code <env>.passenger.pii.erased.v1} và ẩn danh hoá tài khoản Identity tương ứng.
 * <p>
 * Hợp đồng tối thiểu Identity đọc: {@code userRef} (uuid, = {@code passenger.user_ref}; null khi hành khách không có
 * tài khoản thì bỏ qua). TODO(contract): chốt schema đầy đủ với passenger (docs/passenger/passenger-service-brief.md).
 * Lỗi tạm thời (DB, Redis) được thử lại theo error handler; message sai định dạng ({@link IllegalArgumentException})
 * vào DLT ngay. Không log nội dung message.
 */
public class PiiErasedListener {

    private static final Logger LOG = LoggerFactory.getLogger(PiiErasedListener.class);

    private final AccountErasureApi erasure;
    private final JsonMapper json;

    public PiiErasedListener(AccountErasureApi erasure, JsonMapper json) {
        this.erasure = erasure;
        this.json = json;
    }

    @KafkaListener(id = "identity-pii-erased",
            topics = "#{T(vn.hsr.ticket.identity.shared.kernel.Topics).qualified('${identity.env}', "
                    + "T(vn.hsr.ticket.identity.shared.kernel.Topics).PASSENGER_PII_ERASED)}")
    public void onMessage(String message) {
        UUID userId = userRef(message);
        if (userId == null) {
            LOG.debug("passenger.pii.erased không có userRef (hành khách không có tài khoản), bỏ qua");
            return;
        }
        var outcome = erasure.erase(userId);
        LOG.info("Xử lý passenger.pii.erased: uid={} kết quả={}", userId, outcome);
    }

    UUID userRef(String message) {
        JsonNode node;
        try {
            node = json.readTree(message);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("passenger.pii.erased không phải JSON hợp lệ");
        }
        JsonNode ref = node == null ? null : node.get("userRef");
        if (ref == null || ref.isNull()) {
            return null;
        }
        try {
            return UUID.fromString(ref.asString());
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("passenger.pii.erased có userRef không phải uuid");
        }
    }
}
