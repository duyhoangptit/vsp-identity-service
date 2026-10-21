package vn.hsr.ticket.identity.account.api;

import java.util.List;

/** SĐT phải đã được xác thực OTP trước khi gọi. */
public record RegisterCustomerCommand(String tenantCode, String phone, String channel, String deviceRef,
                                      String requestId, List<ConsentAcceptance> consents) {
}
