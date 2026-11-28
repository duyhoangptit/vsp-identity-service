package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Optional;

/** Danh mục mã quyền ({@code identity.permission}). */
public interface PermissionRepository {

    /** Sắp theo mã. */
    List<Permission> findAll();

    Optional<Permission> findByCode(String code);

    Permission insert(String code, int applicationId, String descriptionVi);

    void updateDescription(String code, String descriptionVi);

    void delete(String code);

    /** Số vai trò ACTIVE chứa từng mã (mã không có vai trò nào thì vắng). */
    java.util.Map<String, Integer> activeRoleCounts();

    /** Mã còn nằm trong vai trò nào không, kể cả vai trò đã lưu trữ. */
    boolean inAnyRole(String code);
}
