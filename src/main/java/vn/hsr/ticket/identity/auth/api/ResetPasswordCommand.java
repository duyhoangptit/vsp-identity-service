package vn.hsr.ticket.identity.auth.api;

public record ResetPasswordCommand(String tenantCode, String phone, String otp, String newPassword,
                                   String ipAddress) {

    @Override
    public String toString() {
        return "ResetPasswordCommand[tenantCode=" + tenantCode + "]";
    }
}
