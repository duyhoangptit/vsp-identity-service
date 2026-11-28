package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Ghi vai trò qua API quản trị (đọc dùng {@link RoleRepository}). */
public interface RoleCatalogRepository {

    /** {@code application}: app_code. Vai trò mới ACTIVE, version 0, chưa có quyền. */
    Role insert(int tenantId, String code, String nameVi, String application, boolean sensitive,
                List<String> requiredScopeKeys, UUID by);

    /** Đọc và khoá dòng vai trò ({@code FOR UPDATE}) trong transaction hiện hành. */
    Optional<Role> lockByCode(int tenantId, String code);

    /** Ghi tên, nhạy cảm, khoá phạm vi, tăng version 1, đặt {@code updated_at}, {@code updated_by_user_id}. */
    void update(int roleId, String nameVi, boolean sensitive, List<String> requiredScopeKeys, UUID by);

    /** Thay toàn bộ tập mã quyền của vai trò. */
    void replacePermissions(int roleId, Set<String> permissionCodes);

    void archive(int roleId, UUID by);

    /** Số {@code user_role} khác REVOKED theo vai trò (vai trò không ai giữ thì vắng). */
    Map<Integer, Integer> holderCounts(int tenantId);

    boolean hasPendingRequest(int roleId);
}
