package vn.hsr.ticket.identity.staffbroker.api;

import java.time.Instant;
import java.util.UUID;

/** Admin tạo trước tài khoản nhân viên. Không mang tên hay mã nhân viên. */
public record UserProvisionedPayload(UUID userId, UUID provisionedBy, Instant at) {
}
