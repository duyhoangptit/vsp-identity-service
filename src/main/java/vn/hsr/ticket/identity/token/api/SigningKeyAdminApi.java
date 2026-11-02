package vn.hsr.ticket.identity.token.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Quản lý vòng đời khoá ký theo realm (CLAUDE.md mục 5.4, 8.2, job {@code identity_signing_key_rotate}). */
public interface SigningKeyAdminApi {

    /** Khoá chưa RETIRED của realm, mới nhất trước. */
    List<SigningKeyView> list(String tenantCode);

    /**
     * Bắt đầu xoay khoá: tạo phiên bản khoá mới ở trạng thái PENDING, có trong JWKS ngay, ký sau thời gian chờ cache.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VERSION_CONFLICT khi realm đang có khoá PENDING;
     *         DEPENDENCY_UNAVAILABLE khi không gọi được Vault
     */
    SigningKeyView rotate(String tenantCode, UUID requestedBy);

    /**
     * Một lượt job: realm chưa có khoá thì tạo và dùng ngay; khoá ACTIVE quá tuổi thì bắt đầu xoay; PENDING đủ thời gian
     * chờ thì thành ACTIVE (khoá cũ sang VERIFY_ONLY); VERIFY_ONLY quá hạn thì RETIRED. Chạy lặp và song song nhiều pod
     * an toàn. Lỗi ở một realm không chặn realm khác.
     *
     * @return các realm gặp lỗi kèm nguyên nhân, để job ghi log (lớp application không log)
     */
    List<AdvanceFailure> advanceAll();

    /** Realm không chuyển trạng thái được khoá ký trong một lượt job. */
    record AdvanceFailure(String tenant, RuntimeException cause) {
    }

    record SigningKeyView(String kid, String status, Instant publishAt, Instant signFromAt, Instant signUntilAt,
                          Instant retireAt) {
    }

    /** {@code identity.signing_key.created.v1}. {@code requestedBy} null khi job tự xoay hoặc khởi tạo. */
    record SigningKeyCreatedPayload(String tenant, String kid, Instant publishAt, Instant signFromAt,
                                    UUID requestedBy) {
    }

    /** {@code identity.signing_key.activated.v1}. {@code previousKid} null khi realm chưa có khoá nào. */
    record SigningKeyActivatedPayload(String tenant, String kid, String previousKid, Instant activatedAt,
                                      Instant previousRetireAt) {
    }
}
