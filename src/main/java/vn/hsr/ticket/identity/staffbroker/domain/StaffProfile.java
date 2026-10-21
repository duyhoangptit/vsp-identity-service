package vn.hsr.ticket.identity.staffbroker.domain;

import java.util.UUID;

public record StaffProfile(UUID userId, String employeeCode, byte[] displayNameEnc, String displayNameSearch,
                           int encKeyVersion, String departmentCode) {
}
