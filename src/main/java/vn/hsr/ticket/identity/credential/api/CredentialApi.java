package vn.hsr.ticket.identity.credential.api;

import java.util.UUID;

/** API công khai của module credential: mật khẩu (PIN thanh toán thêm ở giai đoạn ví). */
public interface CredentialApi {

    /**
     * Kiểm tra chính sách rồi băm Argon2id trên bulkhead riêng. Gọi NGOÀI transaction DB.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException VALIDATION_FAILED nếu không đạt chính sách,
     *         RATE_LIMITED (kèm Retry-After) khi hàng đợi băm đầy
     */
    PasswordHash hash(String rawPassword);

    /** Lưu hoặc thay mật khẩu. Gọi trong transaction của use case gọi nó. */
    void store(UUID userId, PasswordHash hash);

    boolean hasPassword(UUID userId);

    /** Xoá mọi credential của người dùng (xoá dữ liệu theo NĐ13). Idempotent. Gọi trong transaction của use case. */
    void deleteAll(UUID userId);

    /** Gỡ khoá và xoá bộ đếm sai (sau khi đặt lại mật khẩu bằng OTP của chủ tài khoản). */
    void unlock(UUID userId);

    /**
     * Xác minh mật khẩu khi đăng nhập. Sai {@code maxFailures} lần thì khoá tài khoản {@code lockDuration}. Đúng thì
     * xoá bộ đếm và băm lại nếu tham số cũ.
     *
     * @return true nếu đúng; false nếu sai hoặc người dùng chưa có mật khẩu
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException ACCOUNT_LOCKED (kèm Retry-After), RATE_LIMITED
     */
    boolean verify(UUID userId, String rawPassword);

    /** Tốn thời gian như một lần xác minh, dùng khi tài khoản không tồn tại để không lộ qua thời gian phản hồi. */
    void burn(String rawPassword);
}
