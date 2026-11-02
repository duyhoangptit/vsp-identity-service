package vn.hsr.ticket.identity.policy.domain;

import java.util.Optional;

public interface TenantRepository {

    Optional<Tenant> findByCode(String code);

    Optional<Tenant> findById(int id);

    java.util.List<Tenant> findAllActive();
}
