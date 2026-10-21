package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Optional;

public interface RoleRepository {

    Optional<Role> findByCode(int tenantId, String roleCode);

    Optional<Role> findById(int roleId);

    List<Role> findAllByTenant(int tenantId);
}
