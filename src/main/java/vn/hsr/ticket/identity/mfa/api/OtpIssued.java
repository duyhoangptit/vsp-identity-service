package vn.hsr.ticket.identity.mfa.api;

import java.time.Instant;

public record OtpIssued(Instant expiresAt, int resendAfterSeconds) {
}
