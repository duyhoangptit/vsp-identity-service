package vn.hsr.ticket.identity.shared.kernel;

/**
 * Kết quả một lượt job xử lý theo dòng: {@code done} dòng đã đổi, {@code failed} dòng lỗi (mỗi dòng một transaction,
 * dòng lỗi không làm hỏng dòng khác; lượt sau thử lại).
 */
public record BatchResult(int done, int failed) {

    public static final BatchResult EMPTY = new BatchResult(0, 0);
}
