package vn.hsr.ticket.identity.mfa.domain;

import java.util.List;
import vn.hsr.ticket.identity.mfa.api.OtpRecipient;

/**
 * Kênh mong muốn theo thứ tự ưu tiên cho từng loại nơi nhận (vd SĐT: {@code [ZALO, SMS]}): notification gửi kênh
 * đầu, lỗi thì chuyển kênh sau. Thêm kênh chỉ cần sửa cấu hình, không sửa code Identity.
 */
public record OtpChannels(List<String> phone, List<String> email) {

    public static final OtpChannels DEFAULTS = new OtpChannels(List.of("SMS"), List.of("EMAIL"));

    public OtpChannels {
        if (phone == null || phone.isEmpty() || email == null || email.isEmpty()) {
            throw new IllegalArgumentException("Cần ít nhất một kênh OTP cho SĐT và cho email");
        }
        phone = List.copyOf(phone);
        email = List.copyOf(email);
    }

    public List<String> forRecipient(OtpRecipient to) {
        return to.phone() != null ? phone : email;
    }
}
