package vn.hsr.ticket.identity.rbac.api;

import java.util.UUID;

/**
 * Lọc yêu cầu gán vai trò. {@code status}: PENDING, APPROVED, REJECTED, EXPIRED. {@code userId} null là mọi người.
 * {@code limit} null là 100, phải trong 1..500, chỉ áp cho trạng thái khác PENDING (hàng chờ luôn trả đủ).
 */
public record RequestQuery(String status, UUID userId, Integer limit) {
}
