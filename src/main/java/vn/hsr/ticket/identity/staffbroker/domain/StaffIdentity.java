package vn.hsr.ticket.identity.staffbroker.domain;

import java.util.List;

/** Danh tính đã xác minh từ id_token của IdP. */
public record StaffIdentity(String issuer, String subject, String displayName, String employeeCode,
                            String department, List<String> groups, List<String> amr) {

    @Override
    public String toString() {
        return "StaffIdentity[subject=" + subject + "]";
    }
}
