package vn.hsr.ticket.identity.session.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface SessionRepository {

    AuthSession save(AuthSession session);

    Optional<AuthSession> findById(UUID id);

    /** Phiên còn hiệu lực của người dùng (chưa thu hồi, chưa hết hạn). */
    List<AuthSession> findActiveByUser(UUID userId);

    /** Phiên còn hiệu lực của người dùng mở bằng một thiết bị gắn khoá. */
    List<AuthSession> findActiveByDevice(UUID userId, UUID userDeviceId, Instant now);

    /** Đặt {@code user_device_id = NULL} cho mọi phiên của người dùng (trước khi xoá thiết bị theo NĐ13). */
    void detachDevices(UUID userId);

    /**
     * Ghi nhận lần dùng phiên: chỉ đẩy {@code last_active_at} lên (không lùi) và chỉ khi phiên chưa bị thu hồi. Không
     * ghi lại toàn bộ phiên từ bản đã đọc, để không xoá mất một lần thu hồi xảy ra song song.
     */
    void touch(UUID sessionId, Instant at);

    /**
     * Ghi nhận xác thực lại (step-up): đẩy {@code authenticated_at} (và {@code last_active_at}) lên, chỉ khi phiên chưa
     * thu hồi. @return {@code false} nếu phiên không còn (đã thu hồi hoặc không tồn tại)
     */
    boolean reauthenticate(UUID sessionId, Instant at);

    /**
     * Xoá tối đa {@code limit} phiên hết hạn trước {@code cutoff} (phiên đã thu hồi giữ {@code expires_at} ban đầu nên
     * bị xoá theo cùng mốc). Dòng đang bị transaction khác khoá được bỏ qua. @return số dòng đã xoá
     */
    int deleteExpiredBefore(Instant cutoff, int limit);

    /**
     * Xoá IP và user agent của tối đa {@code limit} phiên tạo trước {@code cutoff} còn giữ hai trường này.
     * @return số dòng đã ẩn danh
     */
    int anonymizeCreatedBefore(Instant cutoff, int limit);
}
