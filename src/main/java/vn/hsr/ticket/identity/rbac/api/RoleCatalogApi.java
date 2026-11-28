package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.UUID;

/**
 * Quản lý danh mục mã quyền và vai trò qua API (spec 5.12, 5.13). Mã và vai trò của application {@code identity} chỉ
 * đọc. Thay đổi áp dụng ngay (chưa duyệt chéo) và phát sự kiện để BC-21 lưu vết.
 */
public interface RoleCatalogApi {

    /** Mọi mã quyền, sắp theo mã; {@code app} null là mọi application. */
    List<PermissionView> permissions(String app);

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED (định dạng, app lạ hoặc
     *         {@code identity}, mô tả rỗng/quá 255), IDENTIFIER_EXISTS (trùng)
     */
    PermissionView createPermission(String code, String descriptionVi, UUID by);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND, FORBIDDEN (mã identity), VALIDATION_FAILED */
    PermissionView updatePermission(String code, String descriptionVi, UUID by);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND, FORBIDDEN, IN_USE (còn trong vai trò) */
    void deletePermission(String code, UUID by);
}
