package vn.hsr.ticket.identity.rbac.api;

import java.util.List;
import java.util.Set;
import java.util.UUID;

public interface RbacApi {

    /**
     * Gán vai trò. Vai trò thường có hiệu lực ngay; vai trò nhạy cảm tạo yêu cầu chờ duyệt bốn mắt.
     * Ném SCOPE_REQUIRED khi thiếu khoá phạm vi bắt buộc; VALIDATION_FAILED khi application của vai trò không ACTIVE.
     */
    AssignmentOutcome assign(AssignRoleCommand command);

    /**
     * Duyệt yêu cầu. Người duyệt phải khác người yêu cầu và người được gán; application của vai trò không ACTIVE thì
     * VALIDATION_FAILED (yêu cầu vẫn PENDING, từ chối được).
     */
    void approve(UUID requestId, UUID approverId);

    /** Từ chối yêu cầu đang chờ. Không áp quy tắc bốn mắt: ai có quyền duyệt cũng được từ chối. */
    void reject(UUID requestId, UUID approverId);

    void revoke(String tenantCode, UUID userId, String roleCode, UUID revokedBy);

    /**
     * Đồng bộ vai trò tự cấp theo group SSO: cấp vai trò {@code entitledRoleCodes} còn thiếu (nguồn SSO_GROUP, chỉ
     * vai trò không nhạy cảm và không cần phạm vi) và thu hồi vai trò SSO_GROUP không còn được group cấp. Vai trò admin
     * gán tay không bị đụng tới. Danh sách rỗng thu hồi mọi vai trò SSO_GROUP. Vai trò của application không ACTIVE
     * không được cấp mới (vai trò SSO_GROUP đã có vẫn giữ tới khi group thôi cấp).
     */
    void syncGroupRoles(String tenantCode, UUID userId, Set<String> entitledRoleCodes);

    /**
     * Người dùng vừa xác thực MFA: chuyển các vai trò PENDING_MFA (đã duyệt bốn mắt) sang ACTIVE và phát
     * {@code identity.role.assigned.v1}. Gọi trong transaction đăng nhập. @return số vai trò được kích hoạt
     */
    int activatePendingMfa(UUID userId);

    /**
     * Khoá các vai trò PENDING_MFA quá {@code deadline} kể từ lúc duyệt (policy {@code roles.mfaSetupDeadline}, mặc
     * định 7 ngày) và phát {@code identity.role.revoked.v1}. @return số vai trò bị khoá
     */
    int lockExpiredPendingMfa(java.time.Duration deadline);

    /**
     * Job {@code identity_expire_role_request}: yêu cầu gán vai trò chờ duyệt quá {@code ttl} chuyển sang EXPIRED,
     * không duyệt được nữa. @return số yêu cầu hết hạn
     */
    int expirePendingRequests(java.time.Duration ttl);

    /**
     * Vai trò nhạy cảm đang hiệu lực của realm chưa được rà soát trong {@code every} (BR-242), cũ nhất trước, tối đa
     * {@code limit} dòng.
     */
    List<RecertificationDueView> recertificationDue(String tenantCode, java.time.Duration every, int limit);

    /**
     * Job {@code identity_recertify_reminder}: phát {@code identity.role.recertification_due.v1} cho mỗi vai trò của
     * {@link #recertificationDue}. Không tự thu hồi: chưa rà soát thì lượt sau nhắc lại. @return số vai trò được nhắc
     */
    int remindRecertification(String tenantCode, java.time.Duration every, int limit);

    /**
     * Xác nhận vai trò ACTIVE vẫn cần thiết: đặt {@code last_recertified_at} và phát {@code identity.role.recertified.v1}.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND nếu vai trò không đang hiệu lực, FORBIDDEN
     *         nếu tự rà soát quyền của chính mình
     */
    void recertify(String tenantCode, UUID userId, String roleCode, UUID recertifiedBy);

    /** Ma trận vai trò x permission của một realm. */
    List<RoleView> listRoles(String tenantCode);

    /** Các application đang ACTIVE, theo mã. Người gọi lọc theo phạm vi quản lý ({@link AppAccessApi#applications}). */
    List<ApplicationView> applications();

    /** Yêu cầu gán vai trò nhạy cảm đang chờ duyệt của một realm. */
    List<AssignmentRequestView> pendingRequests(String tenantCode);

    /**
     * Yêu cầu gán vai trò theo trạng thái (lịch sử hoặc hàng chờ), xem {@link RequestQuery}.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED nếu trạng thái lạ hoặc limit ngoài 1..500
     */
    List<AssignmentRequestView> requests(String tenantCode, RequestQuery query);

    /**
     * Người dùng có vai trò ACTIVE khớp {@code roleCode} (null: mọi mã) và thuộc application {@code application} (null:
     * mọi app); vai trò lưu trữ không tính. Cả hai null thì mọi người có ít nhất một vai trò ACTIVE.
     */
    Set<UUID> activeHolders(String tenantCode, String roleCode, String application);

    /**
     * Chặn tự khoá hệ thống: gỡ quyền hoặc vô hiệu {@code userId} mà realm không còn tài khoản ACTIVE nào khác có vai
     * trò ACTIVE mang {@code identity.user.manage} thì IN_USE.
     */
    void ensureNotLastManager(String tenantCode, UUID userId);

    /** Vai trò chưa thu hồi của người dùng (mọi trạng thái trừ REVOKED), sắp theo application rồi mã vai trò. */
    List<UserRoleView> rolesOf(UUID userId);

    /** Mã các vai trò đang ACTIVE của người dùng. */
    Set<String> activeRoleCodes(UUID userId);

    /** Tập quyền hiệu lực của người dùng, hợp của các vai trò ACTIVE. */
    Set<String> permissionsOf(UUID userId);

    /** Vai trò ACTIVE, permission và phạm vi ABAC hiện hành (claim token nhân viên, API authz-context). */
    AuthzContextView authzContext(UUID userId);
}
