package vn.hsr.ticket.identity.policy.domain;

/** Dòng {@code tenant_policy} không đọc được hoặc vi phạm ràng buộc. Thông điệp chỉ nêu trường, không chứa dữ liệu. */
public class PolicyFormatException extends RuntimeException {

    public PolicyFormatException(String message) {
        super(message);
    }

    public PolicyFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}
