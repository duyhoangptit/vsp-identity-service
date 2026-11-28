package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Optional;

/** Danh mục mã quyền ({@code identity.permission}). */
public interface PermissionRepository {

    /** Sắp theo mã. */
    List<Permission> findAll();

    Optional<Permission> findByCode(String code);
}
