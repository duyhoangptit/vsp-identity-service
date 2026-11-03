package vn.hsr.ticket.identity.session.api;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SessionApi {

    SessionView open(OpenSessionCommand command);

    /** @return phiên còn hiệu lực, rỗng nếu đã thu hồi hoặc hết hạn. */
    Optional<SessionView> findActive(UUID sessionId);

    /**
     * Như {@link #findActive} nhưng dùng khi phiên được làm mới (refresh): phiên của realm có giới hạn idle mà không
     * được dùng quá hạn thì bị thu hồi (lý do EXPIRED) và trả rỗng; còn hạn thì ghi nhận lần dùng này.
     */
    Optional<SessionView> resume(UUID sessionId);

    /**
     * Người dùng vừa xác thực lại (step-up): token cấp sau đó mang {@code auth_time} mới.
     * @return {@code false} nếu phiên đã thu hồi, hết hạn hoặc nằm trong denylist
     */
    boolean reauthenticate(UUID sessionId);

    /** Thu hồi một phiên, đưa vào denylist và phát {@code identity.session.revoked.v1}. Idempotent. */
    void revoke(UUID sessionId, String reason);

    /** Mốc thu hồi theo người dùng (token có {@code iat <= mốc} bị từ chối), rỗng nếu chưa có hoặc đã hết hạn. */
    Optional<Instant> userRevokedSince(UUID userId);

    /**
     * Token có bị thu hồi không: phiên nằm trong denylist, hoặc {@code issuedAt} không sau mốc thu hồi theo người
     * dùng ({@code iat <= mốc}). Chỉ đọc Redis, dùng cho mọi request cần xác thực.
     */
    boolean isTokenRevoked(UUID sessionId, UUID userId, Instant issuedAt);

    /** Các phiên còn hiệu lực của người dùng, mới nhất trước. */
    List<SessionView> listActive(UUID userId);

    /** Thu hồi mọi phiên của người dùng (đổi mật khẩu, khoá tài khoản, nghi ngờ lộ token). */
    void revokeAll(UUID userId, String reason);

    /**
     * Thu hồi các phiên còn hiệu lực của người dùng trên một kênh, mở trước {@code openedBefore} (vd chốt ca POS: phiên
     * của ca sau không bị ảnh hưởng khi sự kiện tới muộn hoặc bị gửi lại). Không đặt mốc theo người dùng, nên phiên kênh
     * khác vẫn dùng được. Idempotent.
     *
     * @return số phiên bị thu hồi
     */
    int revokeChannel(UUID userId, String channel, Instant openedBefore, String reason);

    /**
     * Thu hồi mọi phiên còn hiệu lực của người dùng mở bằng một thiết bị (gỡ thiết bị): mỗi {@code sid} vào denylist và
     * phát {@code identity.session.revoked.v1}. Không đặt mốc theo người dùng nên phiên trên thiết bị khác vẫn sống.
     * Idempotent.
     *
     * @return số phiên bị thu hồi
     */
    int revokeDevice(UUID userId, UUID userDeviceId, String reason);

    /** Tách mọi phiên của người dùng khỏi thiết bị ({@code user_device_id = NULL}), dùng trước khi xoá thiết bị (NĐ13). */
    void detachDevices(UUID userId);

    /**
     * Job {@code identity_session_purge} (02-DB §15): xoá phiên hết hạn quá {@code retention}, xoá IP và user agent của
     * phiên tạo quá {@code anonymizeAfter}. Chạy theo lô {@code batchSize} dòng, mỗi lô một transaction, tối đa
     * {@code maxBatches} lô mỗi việc. Không đụng Redis (khoá phiên đã hết TTL từ lâu).
     */
    SessionPurgeResult purge(java.time.Duration retention, java.time.Duration anonymizeAfter, int batchSize,
                             int maxBatches);
}
