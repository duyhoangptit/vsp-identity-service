package vn.hsr.ticket.identity.session.api;

/**
 * Kết quả một lượt dọn {@code auth_session}. {@code complete = false}: dừng vì chạm số lô tối đa, phần còn lại chờ
 * lượt sau.
 */
public record SessionPurgeResult(int deleted, int anonymized, boolean complete) {
}
