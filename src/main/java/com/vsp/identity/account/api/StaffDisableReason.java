package com.vsp.identity.account.api;

import java.util.Arrays;
import com.vsp.identity.shared.kernel.DomainException;
import com.vsp.identity.shared.kernel.IdentityError;

/**
 * Lý do admin khoá tài khoản nhân viên (lưu ở {@code user_account.disabled_reason}). {@code OTHER} bắt buộc ghi chú
 * ({@code disabled_note}). Mã hệ thống {@code INACTIVE} (job không hoạt động quá hạn) và {@code IDP_DEACTIVATED} (đã khoá
 * ở authentik) không thuộc danh sách chọn được.
 */
public enum StaffDisableReason {
    RESIGNED,
    LONG_LEAVE,
    SUSPENDED,
    COMPROMISED,
    OTHER;

    /** Tối đa ký tự của ghi chú ({@code disabled_note varchar(500)}). */
    public static final int MAX_NOTE = 500;

    public boolean requiresNote() {
        return this == OTHER;
    }

    /** @throws DomainException VALIDATION_FAILED nếu mã không thuộc danh sách chọn được */
    public static StaffDisableReason parseSelectable(String code) {
        return Arrays.stream(values()).filter(r -> r.name().equals(code)).findFirst()
                .orElseThrow(() -> new DomainException(IdentityError.VALIDATION_FAILED, "Lý do khoá không hợp lệ"));
    }
}
