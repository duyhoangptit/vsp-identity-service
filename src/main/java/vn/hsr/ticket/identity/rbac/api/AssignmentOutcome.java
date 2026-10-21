package vn.hsr.ticket.identity.rbac.api;

import java.util.UUID;

/** {@code pendingRequestId} có giá trị khi vai trò nhạy cảm đang chờ người khác duyệt. */
public record AssignmentOutcome(boolean active, UUID pendingRequestId) {
}
