package vn.hsr.ticket.identity.federation.api;

import java.util.UUID;

/** Một liên kết tài khoản với danh tính của IdP ngoài. */
public record FederatedLinkView(UUID userId, String issuer, String subject) {
}
