package com.vsp.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/**
 * Tài khoản bị vô hiệu được kích hoạt lại. {@code enabledBy} là người thao tác (admin identity hoặc nhân viên CSKH qua
 * customer-service).
 */
public record UserEnabledPayload(UUID userId, UUID enabledBy, Instant at) {
}
