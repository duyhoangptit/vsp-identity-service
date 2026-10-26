package vn.hsr.ticket.identity.rbac.domain;

/** Nguồn cấp vai trò. Chỉ {@link #SSO_GROUP} được thu hồi tự động khi group của nhân viên thay đổi. */
public enum GrantSource {
    ADMIN, SSO_GROUP
}
