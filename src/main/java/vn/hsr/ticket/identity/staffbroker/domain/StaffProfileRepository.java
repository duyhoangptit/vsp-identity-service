package vn.hsr.ticket.identity.staffbroker.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface StaffProfileRepository {

    /**
     * Ghi đè bản sao hồ sơ (SSO hoặc admin tạo trước). Mã nhân viên trùng với hồ sơ khác thì ném
     * DomainException IDENTIFIER_EXISTS.
     */
    void upsert(StaffProfile profile);

    Optional<UUID> findUserIdByEmployeeCode(String employeeCode);

    Optional<StaffProfile> findByUserId(UUID userId);

    /**
     * Hồ sơ có tên (dạng tìm kiếm) chứa {@code text} hoặc mã nhân viên bằng {@code code}; cả hai null thì lấy tất cả.
     * Sắp theo tên.
     */
    default List<StaffProfile> search(String text, String code, int offset, int limit) {
        return search(text, code, null, null, offset, limit);
    }

    default long count(String text, String code) {
        return count(text, code, null, null);
    }

    /**
     * Như {@link #search(String, String, int, int)} và chỉ trong {@code include} (null: không giới hạn), bỏ
     * {@code exclude} (null: không bỏ). Tập rỗng ở {@code include} trả rỗng.
     */
    List<StaffProfile> search(String text, String code, java.util.Set<UUID> include, java.util.Set<UUID> exclude,
                              int offset, int limit);

    long count(String text, String code, java.util.Set<UUID> include, java.util.Set<UUID> exclude);
}
