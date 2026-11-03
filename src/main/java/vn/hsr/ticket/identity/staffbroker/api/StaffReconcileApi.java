package vn.hsr.ticket.identity.staffbroker.api;

/** Job {@code identity_staff_reconcile}: đối chiếu nhân viên đã gắn SSO với danh sách người dùng của authentik. */
public interface StaffReconcileApi {

    /**
     * Vô hiệu tài khoản ACTIVE gắn authentik mà authentik đã khoá hoặc đã xoá (bắt trường hợp lỡ back-channel logout).
     * Không vô hiệu ai nếu authentik trả danh sách rỗng hoặc số tài khoản cần vô hiệu vượt ngưỡng an toàn.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException DEPENDENCY_UNAVAILABLE nếu chưa cấu hình IdP hoặc
     *         không đọc được danh sách người dùng
     */
    StaffReconcileResult reconcile();

    /**
     * @param checked       số tài khoản đã gắn authentik được xét
     * @param disabled      số tài khoản đã vô hiệu
     * @param failed        số tài khoản vô hiệu lỗi (lượt sau thử lại)
     * @param abortedReason lý do dừng không vô hiệu ai; {@code null} nếu chạy bình thường
     */
    record StaffReconcileResult(int checked, int disabled, int failed, String abortedReason) {
    }
}
