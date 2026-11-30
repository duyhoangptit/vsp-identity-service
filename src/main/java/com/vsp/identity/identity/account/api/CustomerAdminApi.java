package com.vsp.identity.account.api;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Thao tác của customer-service trên tài khoản khách (realm {@code CUSTOMER}) qua API nội bộ
 * {@code /internal/v1/customers}. Tài khoản của realm khác hoặc đã ẩn danh ({@code DELETED}) coi như không tồn tại, để
 * quyền CSKH không chạm được tài khoản nhân viên và không lộ ra đó là nhân viên.
 */
public interface CustomerAdminApi {

    int MAX_STATUS_BATCH = 50;

    /**
     * Tìm tài khoản khách theo SĐT (khớp chính xác bằng blind index). Tìm thấy thì ghi
     * {@code identity.customer.accessed.v1} trong cùng transaction (fail-closed như {@link AccountApi#contactsOf}).
     *
     * @throws com.vsp.identity.shared.kernel.DomainException VALIDATION_FAILED nếu SĐT sai định dạng
     */
    Optional<CustomerStatus> lookupByPhone(String phone, String caller);

    /**
     * Trạng thái của tối đa {@value #MAX_STATUS_BATCH} tài khoản khách; id không có hoặc không phải khách thì vắng mặt.
     *
     * @throws com.vsp.identity.shared.kernel.DomainException VALIDATION_FAILED nếu quá giới hạn hoặc có id null
     */
    List<CustomerStatus> statuses(List<UUID> userIds);

    /** Chi tiết tài khoản với SĐT, email đã che. Có dữ liệu thì ghi {@code identity.customer.accessed.v1}. */
    Optional<CustomerAccountDetail> detail(UUID userId, String caller);

    /**
     * Vô hiệu hoá tài khoản khách thay mặt nhân viên CSKH {@code actorUserId}: thu hồi mọi phiên, phát
     * {@code identity.user.disabled.v1}. Đã vô hiệu thì không làm gì (idempotent).
     *
     * @throws com.vsp.identity.shared.kernel.DomainException NOT_FOUND nếu không có tài khoản khách
     */
    void disable(UUID userId, String reasonCode, UUID actorUserId);

    /**
     * Kích hoạt lại tài khoản khách đang bị vô hiệu. Không bị vô hiệu thì không làm gì (idempotent).
     *
     * @throws com.vsp.identity.shared.kernel.DomainException NOT_FOUND nếu không có tài khoản khách
     */
    void enable(UUID userId, UUID actorUserId);

    record CustomerStatus(UUID userId, String status) {
    }

    /** {@code phoneMasked}, {@code emailMasked} đã che trong identity, không bao giờ là giá trị rõ. */
    record CustomerAccountDetail(UUID userId, String status, String disabledReason, Instant createdAt,
                                 Instant lastLoginAt, String phoneMasked, String emailMasked,
                                 List<String> federatedProviders) {
    }
}
