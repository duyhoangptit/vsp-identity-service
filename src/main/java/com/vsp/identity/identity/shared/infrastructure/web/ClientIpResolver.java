package com.vsp.identity.shared.infrastructure.web;

/**
 * Xác định IP khách từ X-Forwarded-For. Client tự đặt được các phần tử đầu, chỉ phần tử do proxy tin cậy thêm vào
 * (tính từ cuối chuỗi) mới đáng tin, nên lấy phần tử thứ N từ phải sang với N là số proxy tin cậy.
 */
public final class ClientIpResolver {

    private ClientIpResolver() {
    }

    public static String resolve(String forwardedFor, String remoteAddr, int trustedProxies) {
        if (forwardedFor == null || forwardedFor.isBlank() || trustedProxies <= 0) {
            return remoteAddr;
        }
        String[] parts = forwardedFor.split(",");
        int index = parts.length - trustedProxies;
        return index >= 0 ? parts[index].trim() : remoteAddr;
    }
}
