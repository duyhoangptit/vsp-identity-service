package com.vsp.identity.federation.application;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import com.vsp.identity.federation.api.FederatedLinkView;
import com.vsp.identity.federation.api.FederationApi;
import com.vsp.identity.federation.api.IdpConfigView;
import com.vsp.identity.federation.domain.FederationRepository;
import com.vsp.identity.policy.api.TenantApi;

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
    public Optional<IdpConfigView> partnerIdpConfig(String tenantCode, String channelCode) {
        return repository.findPartnerIdp(tenants.requireByCode(tenantCode).id(), channelCode);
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
    public boolean isLinked(UUID userId, String providerCode) {
        return repository.isLinked(userId, providerCode);
    }

    @Override
    public List<String> providersOf(UUID userId) {
        return repository.providersOf(userId);
    }

    @Override
    public List<FederatedLinkView> listLinks(String tenantCode, String providerCode) {
        return repository.listLinks(tenants.requireByCode(tenantCode).id(), providerCode);
    }

    @Override
    public void unlinkAll(UUID userId) {
        repository.unlinkAll(userId);
    }
}
