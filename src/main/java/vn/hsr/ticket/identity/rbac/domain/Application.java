package vn.hsr.ticket.identity.rbac.domain;

/** Ứng dụng (hệ thống) sở hữu vai trò và permission. {@code active}: status = ACTIVE. */
public record Application(int id, String code, String nameVi, boolean active) {
}
