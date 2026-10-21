package vn.hsr.ticket.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/** Dấu vết mỗi lần service khác đọc liên hệ giải mã. Không chứa SĐT, email. */
public record ContactsAccessedPayload(UUID userId, String caller, Instant accessedAt) {
}
