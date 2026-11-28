package com.vsp.identity.mfa.api;

import java.time.Instant;

public record OtpIssued(Instant expiresAt, int resendAfterSeconds) {
}
