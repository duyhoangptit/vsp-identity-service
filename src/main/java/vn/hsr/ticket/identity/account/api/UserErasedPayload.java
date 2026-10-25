package vn.hsr.ticket.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/** Bằng chứng đã xoá dữ liệu đăng nhập (audit NĐ13). Không chứa PII. */
public record UserErasedPayload(UUID userId, Instant erasedAt) {
}
