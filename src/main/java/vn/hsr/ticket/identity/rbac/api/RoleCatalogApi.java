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

    /** Vai trò của realm, sắp theo mã; {@code app} null là mọi application; mặc định bỏ vai trò lưu trữ. */
    List<RoleDetailView> roles(String tenantCode, String app, boolean includeArchived);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND */
    RoleDetailView role(String tenantCode, String code);

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED (mã, tên, app không ACTIVE hoặc
     *         {@code identity}, mã quyền lạ/khác app, khoá phạm vi), IDENTIFIER_EXISTS
     */
    RoleDetailView createRole(String tenantCode, String code, String application, RoleDraft draft, UUID by);

    /**
     * Thay tên, nhạy cảm, khoá phạm vi, tập quyền. Có hiệu lực ngay với người đang giữ.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND, FORBIDDEN (vai trò identity),
     *         VALIDATION_FAILED (đã lưu trữ, dữ liệu sai), VERSION_CONFLICT, IN_USE (đổi khoá phạm vi khi còn người giữ)
     */
    RoleDetailView updateRole(String tenantCode, String code, RoleDraft draft, long expectedVersion, UUID by);

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND, FORBIDDEN, VALIDATION_FAILED (đã lưu trữ),
     *         IN_USE (còn người giữ, yêu cầu chờ duyệt hoặc map group)
     */
    void archiveRole(String tenantCode, String code, UUID by);
}
