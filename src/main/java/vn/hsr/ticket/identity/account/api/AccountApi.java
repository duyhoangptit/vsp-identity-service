package vn.hsr.ticket.identity.account.api;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** API công khai của module account. */
public interface AccountApi {

    /**
     * Kiểm tra consent người dùng gửi với danh mục của passenger: đủ mục bắt buộc, đúng phiên bản hiện hành, không
     * trùng, không mã lạ. Trả danh sách đã chuẩn hoá với {@code acceptedAt} do server đặt.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException CONSENT_REQUIRED, VALIDATION_FAILED hoặc
     *         DEPENDENCY_UNAVAILABLE khi không lấy được danh mục
     */
    List<ConsentAcceptance> validateConsents(List<ConsentAcceptance> submitted);

    /** Tạo tài khoản khách và phát {@code identity.user.registered.v1} trong cùng transaction. */
    AccountView registerCustomer(RegisterCustomerCommand command);

    Optional<AccountView> findByPhone(String tenantCode, String phone);

    Optional<AccountView> findById(UUID userId);

    /** Khoá ổn định (hex của blind index) của một SĐT, dùng làm khoá rate limit, OTP, khoá đăng nhập. Không phải PII thô. */
    String identifierKey(String tenantCode, String phone);

    void recordLogin(UUID userId);

    /**
     * Tạo tài khoản liên kết IdP ngoài (nhân viên SSO lần đầu). Không phát {@code identity.user.registered.v1}
     * (sự kiện đó dành cho khách, passenger tiêu thụ). Gọi trong transaction của use case.
     */
    AccountView createFederatedAccount(String tenantCode);

    /** Như {@link #identifierKey} nhưng theo tài khoản (SĐT chính), không cần giải mã SĐT. */
    String identifierKeyOf(UUID userId);

    /**
     * Vô hiệu hoá tài khoản, thu hồi mọi phiên (token cũ bị chặn trong ≤ 60 giây) và phát
     * {@code identity.user.disabled.v1}. Không tự vô hiệu hoá chính mình.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND hoặc FORBIDDEN
     */
    void disable(UUID userId, String reason, UUID disabledBy);

    /** Kích hoạt lại tài khoản đang bị vô hiệu hoá. Phiên đã thu hồi không khôi phục. */
    void enable(UUID userId);

    /**
     * Giải mã SĐT và email của một tài khoản cho service được phép (passenger). Ghi sự kiện audit trong cùng
     * transaction và fail-closed: không ghi được audit thì không trả dữ liệu.
     *
     * @param caller danh tính service gọi (từ chứng chỉ client), dùng cho audit
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND nếu không có tài khoản hoặc đã ẩn danh
     */
    ContactsView contactsOf(UUID userId, String caller);
}
