package vn.hsr.ticket.identity.mfa.api;

import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Nơi nhận OTP: đúng một trong SĐT (E.164) hoặc email (đã chuẩn hoá). Kênh gửi (SMS, Zalo, email, ...) không nằm ở
 * đây: Identity chỉ nêu kênh mong muốn theo cấu hình, notification định tuyến (CLAUDE.md mục 9).
 */
public record OtpRecipient(String phone, String email) {

    public OtpRecipient {
        if ((phone == null) == (email == null)) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Cần đúng một nơi nhận OTP");
        }
    }

    public static OtpRecipient phone(String e164) {
        return new OtpRecipient(e164, null);
    }

    public static OtpRecipient email(String email) {
        return new OtpRecipient(null, email);
    }

    @Override
    public String toString() {
        return phone != null ? "OtpRecipient[phone]" : "OtpRecipient[email]";
    }
}
