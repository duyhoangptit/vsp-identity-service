package vn.hsr.ticket.identity.policy.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Quản lý policy theo version (CLAUDE.md mục 6, 8.2). Mỗi lần công bố tạo version mới ở trạng thái ACTIVE, bản trước
 * chuyển ARCHIVED; quay lại bản cũ là công bố lại YAML của bản đó. Không sửa hay xoá version đã có.
 */
public interface PolicyAdminApi {

    /** Bản đang hiệu lực; tenant chưa có policy thì {@code version = 0}, {@code yaml = null} (đang dùng mặc định). */
    PolicyVersionView current(String tenantCode);

    /** Mọi version, mới nhất trước, không kèm YAML. */
    List<PolicyVersionView> history(String tenantCode);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND khi không có version đó */
    PolicyVersionView version(String tenantCode, int version);

    /**
     * Kiểm YAML bằng đúng bộ đọc của policy engine rồi công bố thành version mới.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED khi YAML không hợp lệ (thông điệp
     *         nêu trường sai); VERSION_CONFLICT khi bản đang hiệu lực khác {@code expectedVersion}
     */
    PolicyVersionView publish(PublishPolicyCommand command);

    /**
     * @param expectedVersion version người sửa đã xem (0 nếu tenant chưa có policy), chống ghi đè thay đổi của người khác
     */
    record PublishPolicyCommand(String tenantCode, String yaml, int expectedVersion, UUID actorId) {
    }

    /** @param yaml null trong danh sách version */
    record PolicyVersionView(String tenantCode, int version, String status, String yaml, UUID createdBy,
                             Instant createdAt) {
    }
}
