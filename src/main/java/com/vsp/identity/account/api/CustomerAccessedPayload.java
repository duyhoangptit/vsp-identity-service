package com.vsp.identity.account.api;

import java.time.Instant;
import java.util.UUID;

/**
 * Dấu vết mỗi lần service khác tra cứu tài khoản khách qua {@code /internal/v1/customers}. {@code kind} là
 * {@code LOOKUP} (theo SĐT) hoặc {@code DETAIL}. Không chứa SĐT, email.
 */
public record CustomerAccessedPayload(UUID userId, String caller, String kind, Instant at) {
}
