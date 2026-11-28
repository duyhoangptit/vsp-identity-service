package vn.hsr.ticket.identity.rbac.infrastructure.web;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import vn.hsr.ticket.identity.rbac.api.AssignmentRequestView;
import vn.hsr.ticket.identity.shared.port.StaffRefPort.StaffRef;

/**
 * Yêu cầu gán vai trò cho màn admin: giữ mọi trường cũ ({@code requestedBy} là UUID) và thêm mã, tên nhân viên
 * ({@code user}, {@code requester}, {@code approver}; null khi không có hồ sơ hoặc chưa quyết).
 */
public record AssignmentRequestResponse(UUID id, UUID userId, String roleCode, Map<String, Object> scope,
                                        UUID requestedBy, Instant createdAt, String application, String status,
                                        String roleNameVi, boolean sensitive, String reason, StaffRef user,
                                        StaffRef requester, StaffRef approver, Instant decidedAt) {

    static AssignmentRequestResponse of(AssignmentRequestView q, Map<UUID, StaffRef> refs) {
        return new AssignmentRequestResponse(q.id(), q.userId(), q.roleCode(), q.scope(), q.requestedBy(),
                q.createdAt(), q.application(), q.status(), q.roleNameVi(), q.sensitive(), q.reason(),
                refs.get(q.userId()), refs.get(q.requestedBy()), q.approverId() == null ? null : refs.get(q.approverId()),
                q.decidedAt());
    }
}
