package vn.hsr.ticket.identity.staffbroker.domain;

public interface StaffProfileRepository {

    /** Ghi đè bản sao hồ sơ từ IdP mỗi lần SSO. */
    void upsert(StaffProfile profile);
}
