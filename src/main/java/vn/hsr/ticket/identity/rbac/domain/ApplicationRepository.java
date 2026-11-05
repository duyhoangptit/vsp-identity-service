package vn.hsr.ticket.identity.rbac.domain;

import java.util.List;
import java.util.Optional;

public interface ApplicationRepository {

    Optional<Application> findByCode(String code);

    List<Application> findAll();
}
