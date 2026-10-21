package vn.hsr.ticket.identity.rbac.domain;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Gán vai trò cho người dùng kèm phạm vi ABAC. */
public final class UserRole {

    private final UUID userId;
    private final int roleId;
    private final Map<String, Object> scope;
    private AssignmentStatus status;
    private Instant lastRecertifiedAt;

    public UserRole(UUID userId, int roleId, Map<String, Object> scope, AssignmentStatus status,
                    Instant lastRecertifiedAt) {
        this.userId = userId;
        this.roleId = roleId;
        this.scope = Map.copyOf(scope);
        this.status = status;
        this.lastRecertifiedAt = lastRecertifiedAt;
    }

    public void activate(Instant now) {
        status = AssignmentStatus.ACTIVE;
        lastRecertifiedAt = now;
    }

    public void revoke() {
        status = AssignmentStatus.REVOKED;
    }

    public UUID userId() {
        return userId;
    }

    public int roleId() {
        return roleId;
    }

    public Map<String, Object> scope() {
        return scope;
    }

    public AssignmentStatus status() {
        return status;
    }

    public Instant lastRecertifiedAt() {
        return lastRecertifiedAt;
    }
}
