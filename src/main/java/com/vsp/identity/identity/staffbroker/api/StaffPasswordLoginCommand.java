package com.vsp.identity.staffbroker.api;

/**
 * Đăng nhập nhân viên bằng mã NV + mật khẩu. {@code channel}: {@code BO} hoặc {@code POS} (null = {@code BO}).
 * {@code ipAddress} dùng cho rate limit; {@code requestId} đi vào sự kiện audit.
 */
public record StaffPasswordLoginCommand(String employeeCode, String password, String channel, String ipAddress,
                                        String requestId) {

    @Override
    public String toString() {
        return "StaffPasswordLoginCommand[channel=" + channel + "]";
    }
}
