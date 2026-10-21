package vn.hsr.ticket.identity.auth.api;

public record ForgotPasswordCommand(String tenantCode, String phone, String ipAddress) {

    @Override
    public String toString() {
        return "ForgotPasswordCommand[tenantCode=" + tenantCode + "]";
    }
}
