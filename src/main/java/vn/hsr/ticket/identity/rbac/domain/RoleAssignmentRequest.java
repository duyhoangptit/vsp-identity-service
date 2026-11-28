package vn.hsr.ticket.identity.rbac.domain;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Yêu cầu gán vai trò nhạy cảm, duyệt bốn mắt: người duyệt phải khác người yêu cầu và khác người được gán.
 */
public final class RoleAssignmentRequest {

    public enum Status { PENDING, APPROVED, REJECTED, EXPIRED }

    private final UUID id;
    private final UUID userId;
    private final int roleId;
    private final UUID requestedBy;
    private final Map<String, Object> scope;
    private final Instant createdAt;
    private final String reason;
    private Status status = Status.PENDING;
    private UUID approver;
    private Instant decidedAt;

    public RoleAssignmentRequest(UUID id, UUID userId, int roleId, UUID requestedBy, Map<String, Object> scope,
                                 Instant createdAt) {
        this(id, userId, roleId, requestedBy, scope, createdAt, null);
    }

    public RoleAssignmentRequest(UUID id, UUID userId, int roleId, UUID requestedBy, Map<String, Object> scope,
                                 Instant createdAt, String reason) {
        this.reason = reason;
        this.id = id;
        this.userId = userId;
        this.roleId = roleId;
        this.requestedBy = requestedBy;
        this.scope = Map.copyOf(scope);
        this.createdAt = createdAt;
    }

    public void approve(UUID approverId, Instant now) {
        ensurePending();
        if (approverId.equals(requestedBy) || approverId.equals(userId)) {
            throw new DomainException(IdentityError.FORBIDDEN, "Người duyệt phải khác người yêu cầu và người được gán");
        }
        status = Status.APPROVED;
        approver = approverId;
        decidedAt = now;
    }

    public void reject(UUID approverId, Instant now) {
        ensurePending();
        status = Status.REJECTED;
        approver = approverId;
        decidedAt = now;
    }

    /** Quá hạn chờ duyệt (job {@code identity_expire_role_request}): không duyệt được nữa, phải gán lại. */
    public void expire(Instant now) {
        ensurePending();
        status = Status.EXPIRED;
        decidedAt = now;
    }

    private void ensurePending() {
        if (status != Status.PENDING) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Yêu cầu đã được xử lý");
        }
    }

    public UUID id() {
        return id;
    }

    public UUID userId() {
        return userId;
    }

    public int roleId() {
        return roleId;
    }

    public UUID requestedBy() {
        return requestedBy;
    }

    public Map<String, Object> scope() {
        return scope;
    }

    public Instant createdAt() {
        return createdAt;
    }

    /** Lý do người gán nhập lúc yêu cầu (tuỳ chọn). */
    public String reason() {
        return reason;
    }

    public Status status() {
        return status;
    }

    public UUID approver() {
        return approver;
    }

    public Instant decidedAt() {
        return decidedAt;
    }
}
