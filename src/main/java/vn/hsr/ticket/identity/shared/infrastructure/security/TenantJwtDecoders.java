package vn.hsr.ticket.identity.shared.infrastructure.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.net.URI;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;

/**
 * Bộ giải mã JWT theo realm của token, dùng chung cho resource server và {@code /internal/v1/tokens/introspect} để chỉ
 * có một chỗ quyết định token nào hợp lệ. Realm lấy từ {@code iss} ({@code .../t/<tenant>}) và phải khớp issuer của
 * tenant đang hoạt động. Khoá là khoá công khai của chính realm đó (không gọi HTTP tới JWKS của mình). Kiểm: chữ ký
 * ES256, iss, exp/nbf, aud và thu hồi phiên/người dùng (Redis lỗi thì ném
 * {@link DependencyUnavailableAuthenticationException}).
 */
public class TenantJwtDecoders {

    private static final String TENANT_PATH = "/t/";

    private final TenantApi tenants;
    private final VerificationKeysApi keys;
    private final SessionRevocationValidator revocation;
    private final Map<String, JwtDecoder> decoders = new ConcurrentHashMap<>();

    public TenantJwtDecoders(TenantApi tenants, VerificationKeysApi keys, SessionApi sessions) {
        this.tenants = tenants;
        this.keys = keys;
        this.revocation = new SessionRevocationValidator(sessions);
    }

    /**
     * Bộ giải mã cho realm ghi trong token (chưa kiểm chữ ký ở bước này).
     *
     * @throws IllegalArgumentException token không phải JWT, issuer không theo mẫu hoặc không khớp tenant nào
     */
    public JwtDecoder decoderFor(String token) {
        String issuer;
        try {
            issuer = JWTParser.parse(token).getJWTClaimsSet().getIssuer();
        } catch (Exception e) {
            throw new IllegalArgumentException("Token không phải JWT");
        }
        TenantView tenant = tenantOf(issuer);
        // Khoá theo cả issuer: tenant đổi issuer thì dùng bộ giải mã mới.
        return decoders.computeIfAbsent(tenant.code() + "|" + tenant.issuer(), k -> decoderOf(tenant));
    }

    private TenantView tenantOf(String issuer) {
        String path = issuer == null ? null : URI.create(issuer).getPath();
        int at = path == null ? -1 : path.lastIndexOf(TENANT_PATH);
        if (at < 0) {
            throw new IllegalArgumentException("issuer không theo mẫu /t/<tenant>");
        }
        TenantView tenant = tenants.requireByCode(path.substring(at + TENANT_PATH.length()));
        if (!tenant.issuer().equals(issuer)) {
            throw new IllegalArgumentException("issuer không khớp tenant");
        }
        return tenant;
    }

    private JwtDecoder decoderOf(TenantView tenant) {
        JWKSource<SecurityContext> source = (selector, context) ->
                selector.select(new JWKSet(new ArrayList<JWK>(keys.publicKeys(tenant.code()))));
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.ES256, source));
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(tenant.issuer()),
                jwt -> jwt.getAudience() != null && jwt.getAudience().contains(VerificationKeysApi.AUDIENCE)
                        ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "sai audience", null)),
                revocation));
        return decoder;
    }
}
