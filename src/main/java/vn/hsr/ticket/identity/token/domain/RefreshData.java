package vn.hsr.ticket.identity.token.domain;

import java.util.UUID;

/** Dữ liệu gắn với một refresh token. Token là chuỗi ngẫu nhiên không mang thông tin. */
public record RefreshData(UUID sessionId, UUID userId, int tenantId, String channel, String acr) {
}
