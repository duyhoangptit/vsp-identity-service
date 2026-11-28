package vn.hsr.ticket.identity.rbac.domain;

import java.time.Instant;

/** Mã quyền dạng {@code <app>.<resource>.<action>}; {@code application} là app_code. */
public record Permission(int id, String code, String application, String descriptionVi, Instant updatedAt) {
}
