package vn.hsr.ticket.identity.credential.api;

import java.time.Instant;
import java.util.UUID;

public record CredentialChangedPayload(UUID userId, String kind, Instant at) {
}
