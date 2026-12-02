package com.vsp.identity.auth.api;

public record ForgotPasswordCommand(String tenantCode, String phone, String ipAddress) {

    @Override
    public String toString() {
        return "ForgotPasswordCommand[tenantCode=" + tenantCode + "]";
    }
}
