package vn.hsr.ticket.identity.rbac.api;

/** Mã quyền trong danh mục. {@code roleCount}: số vai trò ACTIVE chứa mã. {@code editable}: false với mã {@code identity.*}. */
public record PermissionView(String code, String application, String descriptionVi, int roleCount, boolean editable) {
}
