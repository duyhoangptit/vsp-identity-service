package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RbacRepository {

    UserRole save(UserRole userRole);

    Optional<UserRole> find(UUID userId, int roleId);

    List<UserRole> findActiveByUser(UUID userId);

    List<UserRole> findByUserAndStatus(UUID userId, AssignmentStatus status);

    /** Mọi gán vai trò ở {@code status} vào trạng thái đó trước {@code cutoff} (job quét hạn). */
    List<UserRole> findByStatusBefore(AssignmentStatus status, java.time.Instant cutoff);

    RoleAssignmentRequest save(RoleAssignmentRequest request);

    Optional<RoleAssignmentRequest> findRequest(UUID requestId);

    /** Yêu cầu đang chờ duyệt của các vai trò thuộc tenant, cũ nhất trước. */
    List<RoleAssignmentRequest> findPendingRequests(int tenantId);

    /**
     * Chuyển mọi yêu cầu còn PENDING tạo trước {@code cutoff} sang EXPIRED ({@code decided_at = now}) bằng một câu
     * UPDATE có điều kiện {@code status = 'PENDING'}: yêu cầu vừa được duyệt hay từ chối song song không bị ghi đè.
     *
     * @return số yêu cầu hết hạn
     */
    int expirePendingRequests(java.time.Instant cutoff, java.time.Instant now);

    /**
     * Vai trò nhạy cảm đang ACTIVE của tenant mà lần rà soát gần nhất ({@code last_recertified_at}, chưa có thì
     * {@code granted_at}) trước {@code cutoff}, cũ nhất trước, tối đa {@code limit} dòng.
     */
    List<UserRole> findRecertificationDue(int tenantId, java.time.Instant cutoff, int limit);

    /** Mọi dòng {@code user_role} của người dùng có trạng thái khác REVOKED. */
    List<UserRole> findNotRevokedByUser(UUID userId);

    /**
     * Yêu cầu gán vai trò của realm theo trạng thái; {@code userId} null là mọi người. PENDING sắp {@code created_at}
     * tăng, trạng thái khác sắp {@code decided_at} giảm. {@code limit <= 0}: không giới hạn.
     */
    List<RoleAssignmentRequest> findRequests(int tenantId, RoleAssignmentRequest.Status status, UUID userId, int limit);

    /** Người dùng có ít nhất một dòng {@code user_role} ACTIVE thuộc các vai trò {@code roleIds}. */
    java.util.Set<UUID> findActiveUserIds(java.util.Set<Integer> roleIds);
}
