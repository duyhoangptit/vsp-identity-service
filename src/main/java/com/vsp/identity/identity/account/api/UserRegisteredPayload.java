package com.vsp.identity.account.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Payload sự kiện {@code identity.user.registered.v1}. KHÔNG chứa SĐT, email, họ tên:
 * customer-service lấy liên hệ qua API nội bộ có mTLS (CLAUDE.md mục 2.3).
 */
public record UserRegisteredPayload(UUID userId, String tenant, String channel, String deviceRef, String requestId,
                                    String primaryIdentifierType, Instant registeredAt,
                                    List<ConsentAcceptance> consents) {
}
