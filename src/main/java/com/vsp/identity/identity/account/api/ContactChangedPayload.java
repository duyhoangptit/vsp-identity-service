package com.vsp.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/** Định danh liên lạc đã đổi. Không mang giá trị mới: customer-service lấy lại qua API contacts (CLAUDE.md mục 9). */
public record ContactChangedPayload(UUID userId, String identifierType, Instant changedAt) {
}
