package com.vsp.identity.federation.domain;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import com.vsp.identity.federation.api.FederatedLinkView;
import com.vsp.identity.federation.api.IdpConfigView;

public interface FederationRepository {

    Optional<IdpConfigView> findIdp(int tenantId, String providerCode);

    Optional<IdpConfigView> findPartnerIdp(int tenantId, String channelCode);

    Optional<UUID> findUser(int tenantId, String providerCode, String issuer, String subject);

    void link(int tenantId, UUID userId, String providerCode, String issuer, String subject);

    void touch(int tenantId, String providerCode, String issuer, String subject);

    void unlinkAll(UUID userId);

    boolean isLinked(UUID userId, String providerCode);

    List<String> providersOf(UUID userId);

    List<FederatedLinkView> listLinks(int tenantId, String providerCode);
}
