package vn.hsr.ticket.identity.rbac.infrastructure.web;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import vn.hsr.ticket.identity.rbac.api.RecertificationDueView;
import vn.hsr.ticket.identity.shared.port.StaffRefPort.StaffRef;

/** Vai trò quá hạn rà soát cho màn admin: trường cũ cộng mã, tên nhân viên và người cấp/duyệt. */
public record RecertificationResponse(UUID userId, String roleCode, Map<String, Object> scope, Instant lastReviewedAt,
                                      Instant dueAt, String application, StaffRef user, String roleNameVi,
                                      Instant grantedAt, StaffRef grantedBy) {

    static RecertificationResponse of(RecertificationDueView d, Map<UUID, StaffRef> refs, String roleNameVi) {
        return new RecertificationResponse(d.userId(), d.roleCode(), d.scope(), d.lastReviewedAt(), d.dueAt(),
                d.application(), refs.get(d.userId()), roleNameVi, d.grantedAt(),
                d.grantedByUserId() == null ? null : refs.get(d.grantedByUserId()));
    }
}
