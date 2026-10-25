package vn.hsr.ticket.identity.account.api;

import java.util.Locale;
import java.util.regex.Pattern;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Email đã chuẩn hoá (cắt khoảng trắng, chữ thường) trước khi băm blind index (CLAUDE.md mục 4.1). Chỉ kiểm dạng
 * cơ bản; quyền sở hữu được chứng minh bằng OTP gửi tới email.
 */
public record EmailAddress(String value) {

    private static final Pattern SHAPE = Pattern.compile("^[^\\s@]{1,64}@[^\\s@]+\\.[^\\s@]{2,}$");
    private static final int MAX_LENGTH = 254;

    public EmailAddress {
        if (value == null || value.length() > MAX_LENGTH || !SHAPE.matcher(value).matches()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Email không hợp lệ");
        }
    }

    public static EmailAddress parse(String raw) {
        if (raw == null) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Email không hợp lệ");
        }
        return new EmailAddress(raw.trim().toLowerCase(Locale.ROOT));
    }
}
