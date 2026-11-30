package com.vsp.identity.account.api;

import java.util.UUID;

/** SĐT và email đã giải mã. Chỉ trả cho customer-service qua API nội bộ; không ghi log, không đưa vào sự kiện. */
public record ContactsView(UUID userId, String phone, String email) {

    @Override
    public String toString() {
        return "ContactsView[userId=" + userId + "]";
    }
}
