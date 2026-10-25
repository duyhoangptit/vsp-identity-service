package vn.hsr.ticket.identity.session.infrastructure.messaging;

import java.time.Instant;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.session.api.SessionApi;

/**
 * Nghe {@code <env>.pos.shift.closed.v1} và thu hồi phiên POS của nhân viên ca đó (BR-101, policy
 * {@code closeOnShiftClose: [POS]}). Chỉ thu hồi phiên mở trước {@code closedAt}: sự kiện tới muộn hoặc gửi lại không
 * đá nhân viên ra khỏi ca sau.
 * <p>
 * Hợp đồng tối thiểu Identity đọc: {@code staffUserId} (uuid, = {@code identity.user_account.id}) và {@code closedAt}
 * (ISO-8601). TODO(contract): chốt schema với BC-10 (ca có nhiều nhân viên thì gửi mảng hay một sự kiện mỗi người).
 * Thiếu hoặc sai trường thì {@link IllegalArgumentException} và vào DLT ngay. Không log nội dung message.
 */
public class PosShiftClosedListener {

    static final String CHANNEL = "POS";
    static final String REVOKE_REASON = "SHIFT_CLOSED";
    private static final Logger LOG = LoggerFactory.getLogger(PosShiftClosedListener.class);

    private final SessionApi sessions;
    private final JsonMapper json;

    public PosShiftClosedListener(SessionApi sessions, JsonMapper json) {
        this.sessions = sessions;
        this.json = json;
    }

    @KafkaListener(id = "identity-pos-shift-closed",
            topics = "#{T(vn.hsr.ticket.identity.shared.kernel.Topics).qualified('${identity.env}', "
                    + "T(vn.hsr.ticket.identity.shared.kernel.Topics).POS_SHIFT_CLOSED)}")
    public void onMessage(String message) {
        JsonNode node;
        try {
            node = json.readTree(message);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("pos.shift.closed không phải JSON hợp lệ");
        }
        UUID userId;
        Instant closedAt;
        try {
            userId = UUID.fromString(node.get("staffUserId").asString());
            closedAt = Instant.parse(node.get("closedAt").asString());
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("pos.shift.closed thiếu hoặc sai staffUserId/closedAt");
        }
        int revoked = sessions.revokeChannel(userId, CHANNEL, closedAt, REVOKE_REASON);
        LOG.info("Xử lý pos.shift.closed: uid={} số phiên POS thu hồi={}", userId, revoked);
    }
}
