package vn.hsr.ticket.identity.token.domain;

import java.util.UUID;

/** Quyền hiện hành của nhân viên để nhúng vào access token. Đọc lại mỗi lần cấp hoặc refresh token. */
public interface StaffClaimsPort {

    StaffClaims claimsFor(UUID userId);
}
