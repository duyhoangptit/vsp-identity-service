package com.vsp.identity.account.api;

import java.util.UUID;

/**
 * Xoá dữ liệu đăng nhập của khách theo yêu cầu NĐ13. Luôn bắt đầu từ customer-service ({@code customer.pii.erased.v1});
 * Identity không tự khởi xướng (CLAUDE.md mục 2.5).
 */
public interface AccountErasureApi {

    /**
     * Ẩn danh định danh (SĐT/email về NULL), đặt {@code DELETED}, xoá credential và liên kết IdP, thu hồi mọi phiên,
     * phát {@code identity.user.erased.v1}. Không DELETE dòng {@code user_account}. Idempotent.
     */
    ErasureOutcome erase(UUID userId);

    enum ErasureOutcome {
        ERASED, ALREADY_ERASED, NOT_FOUND
    }
}
