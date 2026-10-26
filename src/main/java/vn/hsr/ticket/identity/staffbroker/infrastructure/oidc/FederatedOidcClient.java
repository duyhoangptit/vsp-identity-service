package vn.hsr.ticket.identity.staffbroker.infrastructure.oidc;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.federation.api.OidcClientApi;
import vn.hsr.ticket.identity.federation.api.OidcClientApi.OidcIdentity;
import vn.hsr.ticket.identity.staffbroker.domain.LogoutSubject;
import vn.hsr.ticket.identity.staffbroker.domain.OidcClientPort;
import vn.hsr.ticket.identity.staffbroker.domain.StaffIdentity;

/**
 * Dùng client OIDC chung của module federation và ánh xạ claim của authentik sang {@link StaffIdentity} theo
 * {@code idp_config.attribute_mapping} (khoá mặc định: name, employee_code, department, groups).
 */
public class FederatedOidcClient implements OidcClientPort {

    private final OidcClientApi oidc;

    public FederatedOidcClient(OidcClientApi oidc) {
        this.oidc = oidc;
    }

    @Override
    public String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce,
                                   String codeChallenge, boolean forceReauthentication) {
        return oidc.authorizationUrl(idp, redirectUri, state, nonce, codeChallenge, forceReauthentication);
    }

    @Override
    public StaffIdentity exchange(IdpConfigView idp, String redirectUri, String code, String codeVerifier,
                                  String expectedNonce) {
        return identityOf(oidc.exchange(idp, redirectUri, code, codeVerifier, expectedNonce), idp);
    }

    @Override
    public LogoutSubject verifyLogoutToken(IdpConfigView idp, String logoutToken) {
        OidcIdentity identity = oidc.verifyLogoutToken(idp, logoutToken);
        return new LogoutSubject(identity.issuer(), identity.subject());
    }

    static StaffIdentity identityOf(OidcIdentity identity, IdpConfigView idp) {
        Map<String, String> m = idp.attributeMapping();
        Map<String, Object> claims = identity.claims();
        return new StaffIdentity(identity.issuer(), identity.subject(),
                string(claims.get(m.getOrDefault("displayName", "name"))),
                string(claims.get(m.getOrDefault("employeeCode", "employee_code"))),
                string(claims.get(m.getOrDefault("department", "department"))),
                strings(claims.get(m.getOrDefault("groups", "groups"))), strings(claims.get("amr")),
                authTime(claims.get("auth_time")));
    }

    private static String string(Object claim) {
        return claim == null ? null : claim.toString();
    }

    private static Instant authTime(Object claim) {
        if (claim instanceof Instant at) {
            return at;
        }
        return claim instanceof Number seconds ? Instant.ofEpochSecond(seconds.longValue()) : null;
    }

    private static List<String> strings(Object claim) {
        if (claim instanceof List<?> list) {
            return list.stream().filter(String.class::isInstance).map(String.class::cast).toList();
        }
        return List.of();
    }
}
