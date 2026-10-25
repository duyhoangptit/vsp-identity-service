package vn.hsr.ticket.identity.federation.application;

import java.util.Optional;
import java.util.UUID;
import vn.hsr.ticket.identity.federation.api.FederationApi;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.federation.domain.FederationRepository;
import vn.hsr.ticket.identity.policy.api.TenantApi;

public class FederationService implements FederationApi {

    private final FederationRepository repository;
    private final TenantApi tenants;

    public FederationService(FederationRepository repository, TenantApi tenants) {
        this.repository = repository;
        this.tenants = tenants;
    }

    @Override
    public Optional<IdpConfigView> idpConfig(String tenantCode, String providerCode) {
        return repository.findIdp(tenants.requireByCode(tenantCode).id(), providerCode);
    }

    @Override
    public Optional<UUID> findUser(String tenantCode, String providerCode, String issuer, String subject) {
        return repository.findUser(tenants.requireByCode(tenantCode).id(), providerCode, issuer, subject);
    }

    @Override
    public void link(String tenantCode, UUID userId, String providerCode, String issuer, String subject) {
        repository.link(tenants.requireByCode(tenantCode).id(), userId, providerCode, issuer, subject);
    }

    @Override
    public void recordLogin(String tenantCode, String providerCode, String issuer, String subject) {
        repository.touch(tenants.requireByCode(tenantCode).id(), providerCode, issuer, subject);
    }

    @Override
    public void unlinkAll(UUID userId) {
        repository.unlinkAll(userId);
    }
}
