package com.vsp.identity.auth.api;

public record RequestOtpCommand(String tenantCode, String phone, String ipAddress) {
}
