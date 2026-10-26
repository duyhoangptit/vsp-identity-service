package vn.hsr.ticket.identity.staffbroker.domain;

import java.time.Instant;
import java.util.List;

/** Danh tính đã xác minh từ id_token của IdP. {@code authTime}: claim {@code auth_time} (null nếu IdP không gửi). */
public record StaffIdentity(String issuer, String subject, String displayName, String employeeCode,
                            String department, List<String> groups, List<String> amr, Instant authTime) {

    public StaffIdentity(String issuer, String subject, String displayName, String employeeCode, String department,
                         List<String> groups, List<String> amr) {
        this(issuer, subject, displayName, employeeCode, department, groups, amr, null);
    }

    @Override
    public String toString() {
        return "StaffIdentity[subject=" + subject + "]";
    }
}
