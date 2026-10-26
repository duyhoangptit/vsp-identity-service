package vn.hsr.ticket.identity.federation.api;

import java.util.List;
import java.util.Map;

/**
 * Cấu hình IdP của một realm. Secret không nằm ở đây (chỉ có tham chiếu Vault). {@code channelCode} chỉ có với
 * {@code PARTNER_OIDC} (MOMO, GPBANK, ...).
 */
public record IdpConfigView(String providerCode, String clientId, String clientSecretRef, String issuerUrl,
                            List<String> scopes, Map<String, String> attributeMapping, String channelCode) {

    public IdpConfigView(String providerCode, String clientId, String clientSecretRef, String issuerUrl,
                         List<String> scopes, Map<String, String> attributeMapping) {
        this(providerCode, clientId, clientSecretRef, issuerUrl, scopes, attributeMapping, null);
    }
}
