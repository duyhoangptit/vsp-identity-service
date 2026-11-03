package vn.hsr.ticket.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/**
 * Không mang lý do (văn bản tự do có thể chứa PII). {@code disabledBy} null khi hệ thống tự vô hiệu (không hoạt động
 * quá hạn, IdP đã khoá nhân viên).
 */
public record UserDisabledPayload(UUID userId, UUID disabledBy, Instant at) {
}
