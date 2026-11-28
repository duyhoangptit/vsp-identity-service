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
    private final UUID grantedBy;
    private final GrantSource source;
    private Instant grantedAt;
    private final String grantReason;

    public UserRole(UUID userId, int roleId, Map<String, Object> scope, AssignmentStatus status,
                    Instant lastRecertifiedAt, UUID grantedBy, GrantSource source, Instant grantedAt) {
        this(userId, roleId, scope, status, lastRecertifiedAt, grantedBy, source, grantedAt, null);
    }

    /**
     * @param grantedBy người gán/duyệt; null khi hệ thống tự cấp theo group
     * @param grantedAt lúc vào trạng thái hiện tại (duyệt, có hiệu lực); dùng để tính hạn thiết lập MFA
     * @param grantReason lý do của lần cấp hiện hành; null khi không nhập hoặc cấp theo group
     */
    public UserRole(UUID userId, int roleId, Map<String, Object> scope, AssignmentStatus status,
                    Instant lastRecertifiedAt, UUID grantedBy, GrantSource source, Instant grantedAt,
                    String grantReason) {
        this.userId = userId;
        this.roleId = roleId;
        this.scope = Map.copyOf(scope);
        this.status = status;
        this.lastRecertifiedAt = lastRecertifiedAt;
        this.grantedBy = grantedBy;
        this.source = java.util.Objects.requireNonNull(source);
        this.grantedAt = grantedAt;
        this.grantReason = grantReason;
    }

    public void activate(Instant now) {
        status = AssignmentStatus.ACTIVE;
        lastRecertifiedAt = now;
        grantedAt = now;
    }

    /** Đã duyệt nhưng người được gán chưa có phiên qua MFA: quyền chưa có hiệu lực. */
    public void awaitMfa(Instant now) {
        status = AssignmentStatus.PENDING_MFA;
        grantedAt = now;
    }

    /** Người có quyền duyệt xác nhận vai trò vẫn cần thiết (rà soát định kỳ, BR-242). */
    public void recertify(Instant now) {
        lastRecertifiedAt = now;
    }

    /** Lần rà soát gần nhất, chưa rà soát lần nào thì lúc vào trạng thái hiện tại. */
    public Instant reviewedAt() {
        return lastRecertifiedAt != null ? lastRecertifiedAt : grantedAt;
    }

    /** Quá hạn thiết lập MFA: khoá, muốn có lại phải gán và duyệt lại. */
    public void lock() {
        status = AssignmentStatus.LOCKED;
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

    public UUID grantedBy() {
        return grantedBy;
    }

    public GrantSource source() {
        return source;
    }

    public Instant grantedAt() {
        return grantedAt;
    }

    public String grantReason() {
        return grantReason;
    }
}
