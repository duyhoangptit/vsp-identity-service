package vn.hsr.ticket.identity.shared.port;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Tra mã và tên hiển thị (đã giải mã) của nhân viên theo lô, để module khác (vd {@code rbac}) ghép vào response admin
 * mà không phụ thuộc {@code staffbroker}. Id không có {@code staff_profile} thì vắng trong kết quả.
 */
public interface StaffRefPort {

    /** Danh sách rỗng trả map rỗng, không truy vấn. */
    Map<UUID, StaffRef> refs(Collection<UUID> userIds);

    /** @return null khi {@code userId} null hoặc không có hồ sơ */
    default StaffRef ref(UUID userId) {
        return userId == null ? null : refs(List.of(userId)).get(userId);
    }

    record StaffRef(UUID userId, String employeeCode, String displayName) {

        @Override
        public String toString() {
            return "StaffRef[userId=" + userId + "]";
        }
    }
}
