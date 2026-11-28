package com.vsp.identity.auth.api;

public record VerifyMfaCommand(String mfaToken, String otp, String ipAddress, String requestId) {

    @Override
    public String toString() {
        return "VerifyMfaCommand[]";
    }
}
