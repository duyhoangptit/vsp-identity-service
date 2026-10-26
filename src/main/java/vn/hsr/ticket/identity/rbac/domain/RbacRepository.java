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
}
