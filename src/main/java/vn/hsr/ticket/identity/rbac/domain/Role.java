package vn.hsr.ticket.identity.rbac.domain;

import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * Vai trò. {@code sensitive}: cần duyệt bốn mắt và MFA. {@code application}: app_code sở hữu vai trò. {@code requiredScopeKeys}: khoá ABAC bắt buộc, ví dụ branchId.
 * {@code status}: {@code ACTIVE} hoặc {@code ARCHIVED} (lưu trữ: không gán được, ẩn khỏi danh mục). {@code version}: khoá lạc
 * quan khi sửa qua API.
 */
public record Role(int id, int tenantId, String code, boolean sensitive, List<String> requiredScopeKeys,
                   Set<String> permissions, String application, String nameVi, String status, long version,
                   Instant updatedAt) {

    public static final String ACTIVE = "ACTIVE", ARCHIVED = "ARCHIVED";

    /** Vai trò seed/test: tên = mã, đang ACTIVE, version 0. */
    public Role(int id, int tenantId, String code, boolean sensitive, List<String> requiredScopeKeys,
                Set<String> permissions, String application) {
        this(id, tenantId, code, sensitive, requiredScopeKeys, permissions, application, code, ACTIVE, 0, null);
    }

    public boolean archived() {
        return ARCHIVED.equals(status);
    }
}
