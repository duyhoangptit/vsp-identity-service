package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Yêu cầu gán vai trò nhạy cảm. {@code approverId}, {@code decidedAt} null khi còn PENDING (hết hạn: không người duyệt). */
public record AssignmentRequestView(UUID id, UUID userId, String roleCode, Map<String, Object> scope,
                                    UUID requestedBy, Instant createdAt, String application, String status,
                                    String roleNameVi, boolean sensitive, String reason, UUID approverId,
                                    Instant decidedAt) {

    public AssignmentRequestView(UUID id, UUID userId, String roleCode, Map<String, Object> scope, UUID requestedBy,
                                 Instant createdAt, String application) {
        this(id, userId, roleCode, scope, requestedBy, createdAt, application, "PENDING", roleCode, true, null, null,
                null);
    }
}
