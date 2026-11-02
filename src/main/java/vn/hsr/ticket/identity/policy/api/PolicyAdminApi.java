package vn.hsr.ticket.identity.policy.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Quản lý policy theo version với duyệt bốn mắt (CLAUDE.md mục 6, 8.2): một người đề xuất (DRAFT), người thứ hai
 * duyệt (ACTIVE, bản trước chuyển ARCHIVED) hoặc từ chối (REJECTED). Mỗi tenant tối đa một bản chờ duyệt. Quay lại bản
 * cũ là đề xuất lại YAML của bản đó. Không sửa hay xoá version đã có.
 */
public interface PolicyAdminApi {

    /** Bản đang hiệu lực; tenant chưa có policy thì {@code version = 0}, {@code yaml = null} (đang dùng mặc định). */
    PolicyVersionView current(String tenantCode);

    /** Mọi version (kể cả bản chờ duyệt, bị từ chối), mới nhất trước, không kèm YAML. */
    List<PolicyVersionView> history(String tenantCode);

    /** @throws vn.hsr.ticket.identity.shared.kernel.DomainException NOT_FOUND khi không có version đó */
    PolicyVersionView version(String tenantCode, int version);

    /**
     * Kiểm YAML bằng đúng bộ đọc của policy engine rồi lưu thành bản chờ duyệt.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED khi YAML không hợp lệ (thông điệp
     *         nêu trường sai); VERSION_CONFLICT khi bản đang hiệu lực khác {@code expectedVersion} hoặc đã có bản chờ
     */
    PolicyVersionView propose(ProposePolicyCommand command);

    /**
     * Kích hoạt bản chờ duyệt. Có hiệu lực ngay ở instance này, instance khác sau tối đa TTL cache.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException FORBIDDEN khi người duyệt là người đề xuất;
     *         VERSION_CONFLICT khi bản đang hiệu lực đã đổi kể từ lúc đề xuất (từ chối rồi đề xuất lại)
     */
    PolicyVersionView approve(String tenantCode, int version, UUID approverId);

    /** Từ chối bản chờ duyệt; người đề xuất cũng dùng để tự rút. */
    void reject(String tenantCode, int version, UUID actorId);

    /**
     * @param expectedVersion version đang hiệu lực mà người đề xuất đã xem (0 nếu tenant chưa có policy)
     */
    record ProposePolicyCommand(String tenantCode, String yaml, int expectedVersion, UUID actorId) {
    }

    /**
     * @param yaml        null trong danh sách version
     * @param baseVersion bản ACTIVE lúc đề xuất, để người duyệt so khác biệt
     * @param createdBy   người đề xuất
     * @param decidedBy   người duyệt hoặc từ chối
     */
    record PolicyVersionView(String tenantCode, int version, String status, String yaml, Integer baseVersion,
                             UUID createdBy, Instant createdAt, UUID decidedBy, Instant decidedAt) {
    }
}
