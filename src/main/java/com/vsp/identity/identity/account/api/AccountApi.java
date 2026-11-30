package com.vsp.identity.account.api;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import com.vsp.identity.shared.kernel.BatchResult;

/** API công khai của module account. */
public interface AccountApi {

    /**
     * Kiểm tra consent người dùng gửi với danh mục của customer-service: đủ mục bắt buộc, đúng phiên bản hiện hành, không
     * trùng, không mã lạ. Trả danh sách đã chuẩn hoá với {@code acceptedAt} do server đặt.
     *
     * @throws com.vsp.identity.shared.kernel.DomainException CONSENT_REQUIRED, VALIDATION_FAILED hoặc
     *         DEPENDENCY_UNAVAILABLE khi không lấy được danh mục
     */
    List<ConsentAcceptance> validateConsents(List<ConsentAcceptance> submitted);

    /** Tạo tài khoản khách và phát {@code identity.user.registered.v1} trong cùng transaction. */
    AccountView registerCustomer(RegisterCustomerCommand command);

    Optional<AccountView> findByPhone(String tenantCode, String phone);

    Optional<AccountView> findById(UUID userId);

    /** Id các tài khoản của realm {@code tenantCode} ở trạng thái {@code status} (PENDING, ACTIVE, LOCKED, DISABLED). */
    java.util.Set<UUID> idsByStatus(String tenantCode, String status);

    /** Như {@link #findById} kèm lý do vô hiệu, lần đăng nhập gần nhất, lúc tạo (màn chi tiết nhân viên). */
    Optional<AccountDetailView> detail(UUID userId);

    /** Khoá ổn định (hex của blind index) của một SĐT, dùng làm khoá rate limit, OTP, khoá đăng nhập. Không phải PII thô. */
    String identifierKey(String tenantCode, String phone);

    void recordLogin(UUID userId);

    /**
     * Tạo tài khoản liên kết IdP ngoài (nhân viên SSO lần đầu). Không phát {@code identity.user.registered.v1}
     * (sự kiện đó dành cho khách, customer-service tiêu thụ). Gọi trong transaction của use case.
     */
    AccountView createFederatedAccount(String tenantCode);

    /** Tài khoản nhân viên tạo trước (PENDING), chưa đăng nhập được tới lần SSO đầu tiên. Gọi trong transaction. */
    AccountView createProvisionedAccount(String tenantCode);

    /** Lần SSO đầu gắn được danh tính IdP vào tài khoản tạo trước: PENDING sang ACTIVE. Gọi trong transaction. */
    void activateProvisioned(UUID userId);

    /** Như {@link #identifierKey} nhưng theo tài khoản (SĐT chính), không cần giải mã SĐT. */
    String identifierKeyOf(UUID userId);

    /**
     * Khoá ổn định (không phải PII) của một giá trị SĐT/email trong realm của người dùng, dùng làm khoá OTP khi đổi
     * định danh. {@code value} đã chuẩn hoá ({@link PhoneNumber#e164()}, {@link EmailAddress#value()}).
     */
    String contactKey(UUID userId, ContactType type, String value);

    /**
     * Kiểm tra trước khi gửi OTP đổi định danh: chỉ tài khoản khách đang hoạt động (định danh nhân viên do IdP quản lý),
     * giá trị khác giá trị hiện tại và chưa thuộc tài khoản khác.
     *
     * @throws com.vsp.identity.shared.kernel.DomainException NOT_FOUND, FORBIDDEN (nhân viên), ACCOUNT_LOCKED,
     *         VALIDATION_FAILED (trùng giá trị hiện tại), IDENTIFIER_EXISTS
     */
    void ensureContactChangeable(UUID userId, ContactType type, String value);

    /**
     * Đặt SĐT/email mới (đã xác thực OTP) và phát {@code identity.user.contact_changed.v1} (không mang giá trị) trong
     * cùng transaction. Ném như {@link #ensureContactChangeable}; hai tài khoản cùng đổi sang một giá trị thì tài khoản
     * sau nhận IDENTIFIER_EXISTS.
     */
    void changeContact(UUID userId, ContactType type, String value);

    /**
     * Vô hiệu hoá tài khoản, thu hồi mọi phiên (token cũ bị chặn trong ≤ 60 giây) và phát
     * {@code identity.user.disabled.v1}. Không tự vô hiệu hoá chính mình.
     *
     * @throws com.vsp.identity.shared.kernel.DomainException NOT_FOUND hoặc FORBIDDEN
     */
    default void disable(UUID userId, String reason, UUID disabledBy) {
        disable(userId, reason, null, disabledBy);
    }

    /** Như {@link #disable(UUID, String, UUID)} kèm ghi chú ({@code disabled_note}, không đưa vào sự kiện). */
    void disable(UUID userId, String reason, String note, UUID disabledBy);

    /**
     * Job {@code identity_disable_inactive} (BR-242): vô hiệu tài khoản ACTIVE của realm {@code tenantCode} không đăng
     * nhập trong {@code inactiveFor} (chưa đăng nhập lần nào thì tính từ lúc tạo), tối đa {@code limit} tài khoản mỗi
     * lượt. Như {@link #disable} với lý do {@code INACTIVE}, người vô hiệu {@code null} (hệ thống). Mỗi tài khoản một
     * transaction, đọc lại và kiểm lại điều kiện trước khi ghi nên chạy song song trên nhiều pod không vô hiệu hai lần.
     */
    BatchResult disableInactive(String tenantCode, java.time.Duration inactiveFor, int limit);

    /**
     * Kích hoạt lại tài khoản đang bị vô hiệu hoá và phát {@code identity.user.enabled.v1} trong cùng transaction.
     * Tài khoản không bị vô hiệu thì không làm gì, không phát sự kiện. Phiên đã thu hồi không khôi phục.
     *
     * @param enabledBy người thao tác
     * @throws com.vsp.identity.shared.kernel.DomainException NOT_FOUND
     */
    void enable(UUID userId, UUID enabledBy);

    /**
     * Giải mã SĐT và email của một tài khoản cho service được phép (customer-service). Ghi sự kiện audit trong cùng
     * transaction và fail-closed: không ghi được audit thì không trả dữ liệu.
     *
     * @param caller danh tính service gọi (từ chứng chỉ client), dùng cho audit
     * @throws com.vsp.identity.shared.kernel.DomainException NOT_FOUND nếu không có tài khoản hoặc đã ẩn danh
     */
    ContactsView contactsOf(UUID userId, String caller);
}
