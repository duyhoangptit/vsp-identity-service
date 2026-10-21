package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RbacRepository {

    UserRole save(UserRole userRole);

    Optional<UserRole> find(UUID userId, int roleId);

    List<UserRole> findActiveByUser(UUID userId);

    RoleAssignmentRequest save(RoleAssignmentRequest request);

    Optional<RoleAssignmentRequest> findRequest(UUID requestId);

    /** Yêu cầu đang chờ duyệt của các vai trò thuộc tenant, cũ nhất trước. */
    List<RoleAssignmentRequest> findPendingRequests(int tenantId);
}
