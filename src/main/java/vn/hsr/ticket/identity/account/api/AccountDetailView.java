package vn.hsr.ticket.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/** Thông tin tài khoản cho màn admin. {@code lastLoginAt} chỉ chính xác tới khoảng 1 giờ. */
public record AccountDetailView(UUID id, int tenantId, String status, String disabledReason, Instant lastLoginAt,
                                Instant createdAt) {
}
