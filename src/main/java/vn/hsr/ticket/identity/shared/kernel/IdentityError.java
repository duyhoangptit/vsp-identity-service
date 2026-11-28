package vn.hsr.ticket.identity.shared.kernel;

/**
 * Mã lỗi của Identity, định dạng {@code IDN-<HTTP><SEQ>} (xem CLAUDE.md mục 8.4).
 * Thông điệp là tiếng Việt, dành cho client hiển thị. Không bao giờ đưa dữ liệu nhạy cảm vào thông điệp.
 */
public enum IdentityError {
    UNAUTHENTICATED("IDN-4010", 401, "Cần đăng nhập hoặc phiên đăng nhập không hợp lệ"),
    INVALID_CREDENTIALS("IDN-4011", 401, "Thông tin đăng nhập không đúng"),
    REFRESH_TOKEN_INVALID("IDN-4012", 401, "Phiên đăng nhập không hợp lệ hoặc đã hết hạn"),
    SESSION_REVOKED("IDN-4013", 401, "Phiên đăng nhập đã bị thu hồi"),
    STEP_UP_FAILED("IDN-4014", 401, "Xác nhận giao dịch không hợp lệ"),
    OTP_INVALID("IDN-4015", 401, "Mã OTP không đúng hoặc đã hết hạn"),
    REGISTRATION_TICKET_INVALID("IDN-4016", 401, "Phiên đăng ký không hợp lệ hoặc đã hết hạn"),
    FORBIDDEN("IDN-4031", 403, "Không đủ quyền thực hiện thao tác này"),
    ROLE_REQUIRES_MFA("IDN-4032", 403, "Vai trò nhạy cảm cần xác thực nhiều lớp"),
    STEP_UP_REQUIRED("IDN-4033", 403, "Cần xác nhận giao dịch"),
    REAUTH_REQUIRED("IDN-4034", 403, "Cần đăng nhập lại để thực hiện thao tác này"),
    NOT_FOUND("IDN-4041", 404, "Không tìm thấy dữ liệu"),
    ACCOUNT_NOT_REGISTERED("IDN-4042", 404, "Số điện thoại chưa đăng ký tài khoản"),
    SOCIAL_LINK_REQUIRED("IDN-4043", 404, "Tài khoản mạng xã hội chưa liên kết, cần xác thực số điện thoại"),
    IDENTIFIER_EXISTS("IDN-4091", 409, "Định danh đã tồn tại"),
    VERSION_CONFLICT("IDN-4092", 409, "Dữ liệu đã được người khác thay đổi, hãy tải lại rồi thử lại"),
    IN_USE("IDN-4093", 409, "Dữ liệu đang được sử dụng"),
    CHALLENGE_EXPIRED("IDN-4101", 410, "Yêu cầu xác nhận đã hết hạn hoặc đã được dùng"),
    SCOPE_REQUIRED("IDN-4221", 422, "Vai trò này cần khai báo phạm vi"),
    VALIDATION_FAILED("IDN-4222", 422, "Dữ liệu không hợp lệ"),
    CONSENT_REQUIRED("IDN-4223", 422, "Cần đồng ý các điều khoản bắt buộc ở phiên bản hiện hành"),
    ACCOUNT_LOCKED("IDN-4231", 423, "Tài khoản tạm thời bị khoá do đăng nhập sai nhiều lần"),
    PIN_LOCKED("IDN-4232", 423, "PIN thanh toán đang bị khoá"),
    OTP_LOCKED("IDN-4233", 423, "Xác thực OTP tạm thời bị khoá"),
    RATE_LIMITED("IDN-4291", 429, "Vượt giới hạn yêu cầu, vui lòng thử lại sau"),
    INTERNAL_ERROR("IDN-5001", 500, "Đã có lỗi xảy ra, vui lòng thử lại sau"),
    DEPENDENCY_UNAVAILABLE("IDN-5031", 503, "Dịch vụ tạm thời không sẵn sàng");

    private final String code;
    private final int httpStatus;
    private final String defaultMessage;

    IdentityError(String code, int httpStatus, String defaultMessage) {
        this.code = code;
        this.httpStatus = httpStatus;
        this.defaultMessage = defaultMessage;
    }

    public String code() {
        return code;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public String defaultMessage() {
        return defaultMessage;
    }
}
