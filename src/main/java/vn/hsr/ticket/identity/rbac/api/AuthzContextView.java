package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Quyền hiện hành của một người dùng: từng vai trò ACTIVE kèm permission và phạm vi ABAC của chính vai trò đó, cộng
 * bản gộp ({@code permissions}, {@code attrs}) dùng cho claim token. Bản gộp mất liên kết vai trò-phạm vi (vai trò A ở
 * chi nhánh X, vai trò B ở chi nhánh Y thì attrs có cả X và Y); BC cần chính xác thì đọc {@code roles}.
 */
public record AuthzContextView(UUID userId, List<RoleGrant> roles, Set<String> permissions,
                               Map<String, List<String>> attrs) {

    public record RoleGrant(String roleCode, Set<String> permissions, Map<String, List<String>> scope,
                            String application) {
    }
}
