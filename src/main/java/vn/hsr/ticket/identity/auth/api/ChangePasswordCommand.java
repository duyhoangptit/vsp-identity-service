package vn.hsr.ticket.identity.auth.api;

import java.util.UUID;

/**
 * Đặt hoặc đổi mật khẩu. Đã có mật khẩu thì cần {@code currentPassword}; chưa có thì cần {@code otp} vừa gửi tới
 * SĐT của chính tài khoản (CLAUDE.md mục 8.1: yêu cầu xác thực lại).
 */
public record ChangePasswordCommand(UUID userId, String currentPassword, String otp, String newPassword) {

    @Override
    public String toString() {
        return "ChangePasswordCommand[userId=" + userId + "]";
    }
}
