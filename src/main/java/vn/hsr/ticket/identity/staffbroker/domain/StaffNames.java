package vn.hsr.ticket.identity.staffbroker.domain;

import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Pattern;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** Chuẩn hoá tên và mã nhân viên, dùng chung cho SSO (đồng bộ từ IdP) và màn quản trị (tạo trước, tìm kiếm). */
public final class StaffNames {

    private static final Pattern EMPLOYEE_CODE = Pattern.compile("^[A-Z0-9][A-Z0-9_.-]{0,31}$");

    private StaffNames() {
    }

    /** Chữ thường, không dấu, tối đa 150 ký tự: cột {@code display_name_search}. */
    public static String searchForm(String name) {
        String folded = Normalizer.normalize(name, Normalizer.Form.NFD).replaceAll("\\p{M}", "")
                .replace('đ', 'd').replace('Đ', 'D').toLowerCase(Locale.ROOT).trim();
        return folded.length() > 150 ? folded.substring(0, 150) : folded;
    }

    /** Mã nhân viên viết hoa, bỏ khoảng trắng hai đầu; null hoặc rỗng thì trả null. */
    public static String employeeCode(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String code = raw.trim().toUpperCase(Locale.ROOT);
        if (!EMPLOYEE_CODE.matcher(code).matches()) {
            throw new DomainException(IdentityError.VALIDATION_FAILED, "Mã nhân viên không hợp lệ");
        }
        return code;
    }
}
