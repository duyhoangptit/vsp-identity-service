package vn.hsr.ticket.identity.auth.api;

import java.util.List;
import vn.hsr.ticket.identity.account.api.ConsentAcceptance;

/**
 * Đăng ký khách bằng SĐT, kèm danh sách consent đã chấp nhận (CLAUDE.md mục 2.3). Xác thực SĐT bằng đúng một trong
 * hai: {@code otp} mới nhận, hoặc {@code registrationTicket} do {@code /otp/verify} cấp khi SĐT chưa đăng ký.
 */
public record RegisterCommand(String tenantCode, String phone, String otp, String registrationTicket, String channel,
                              String deviceRef, String ipAddress, String requestId,
                              List<ConsentAcceptance> consents, String password) {

    /** Đăng ký không đặt mật khẩu (chỉ đăng nhập OTP). */
    public RegisterCommand(String tenantCode, String phone, String otp, String registrationTicket, String channel,
                           String deviceRef, String ipAddress, String requestId, List<ConsentAcceptance> consents) {
        this(tenantCode, phone, otp, registrationTicket, channel, deviceRef, ipAddress, requestId, consents, null);
    }

    @Override
    public String toString() {
        return "RegisterCommand[tenantCode=" + tenantCode + ", channel=" + channel + "]";
    }
}
