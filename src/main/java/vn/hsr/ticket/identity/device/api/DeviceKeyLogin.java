package vn.hsr.ticket.identity.device.api;

import java.util.UUID;

/** Kết quả xác minh chữ ký đăng nhập: chủ khoá, realm của khoá và thiết bị để gắn vào phiên. */
public record DeviceKeyLogin(UUID userId, int tenantId, UUID userDeviceId) {
}
