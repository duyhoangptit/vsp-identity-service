package vn.hsr.ticket.identity.rbac.api;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Vai trò trong danh mục. {@code permissions}: mã → mô tả tiếng Việt (null nếu chưa có). {@code holderCount}: số người
 * đang giữ ở trạng thái khác REVOKED. {@code editable}: false với vai trò {@code identity}. {@code version}: gửi lại
 * làm {@code expectedVersion} khi sửa.
 */
public record RoleDetailView(String code, String nameVi, String application, boolean sensitive,
                             List<String> requiredScopeKeys, Map<String, String> permissions, String status,
                             int holderCount, boolean editable, long version, Instant updatedAt) {
}
