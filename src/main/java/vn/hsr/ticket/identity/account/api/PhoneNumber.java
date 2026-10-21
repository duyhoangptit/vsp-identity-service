package vn.hsr.ticket.identity.account.api;

import java.util.regex.Pattern;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Số điện thoại di động Việt Nam, chuẩn hoá về E.164 ({@code +84xxxxxxxxx}).
 * BR-099: SĐT đã xác thực OTP là định danh chính của khách. Chấp nhận 0xxxxxxxxx, 84xxxxxxxxx, +84xxxxxxxxx.
 */
public record PhoneNumber(String e164) {

    private static final Pattern NATIONAL = Pattern.compile("^[35789]\\d{8}$");

    public PhoneNumber {
        if (e164 == null || !e164.startsWith("+84") || !NATIONAL.matcher(e164.substring(3)).matches()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Số điện thoại không hợp lệ");
        }
    }

    public static PhoneNumber parse(String raw) {
        if (raw == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Số điện thoại không hợp lệ");
        }
        String digits = raw.replaceAll("[\\s.\\-()]", "");
        String national;
        if (digits.startsWith("+84")) {
            national = digits.substring(3);
        } else if (digits.startsWith("84") && digits.length() == 11) {
            national = digits.substring(2);
        } else if (digits.startsWith("0")) {
            national = digits.substring(1);
        } else {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Số điện thoại không hợp lệ");
        }
        return new PhoneNumber("+84" + national);
    }
}
