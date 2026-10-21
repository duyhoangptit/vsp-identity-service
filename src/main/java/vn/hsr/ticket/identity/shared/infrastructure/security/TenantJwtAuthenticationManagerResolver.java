package vn.hsr.ticket.identity.shared.infrastructure.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.policy.api.TenantView;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;

/**
 * Chọn bộ xác thực JWT theo realm của token: realm lấy từ {@code iss} ({@code .../t/<tenant>}), rồi đối chiếu với
 * tenant đang hoạt động. Khoá xác minh là khoá công khai của chính realm đó (không gọi HTTP tới JWKS của mình).
 * Kiểm: chữ ký ES256, iss, exp/nbf, aud và thu hồi phiên/người dùng.
 */
public class TenantJwtAuthenticationManagerResolver implements AuthenticationManagerResolver<HttpServletRequest> {

    private static final String TENANT_PATH = "/t/";

    private final TenantApi tenants;
    private final VerificationKeysApi keys;
    private final SessionRevocationValidator revocation;
    private final BearerTokenResolver bearer = new DefaultBearerTokenResolver();
    private final Map<String, AuthenticationManager> managers = new ConcurrentHashMap<>();

    public TenantJwtAuthenticationManagerResolver(TenantApi tenants, VerificationKeysApi keys, SessionApi sessions) {
        this.tenants = tenants;
        this.keys = keys;
        this.revocation = new SessionRevocationValidator(sessions);
    }

    @Override
    public AuthenticationManager resolve(HttpServletRequest request) {
        String token = bearer.resolve(request);
        try {
            String issuer = JWTParser.parse(token).getJWTClaimsSet().getIssuer();
            TenantView tenant = tenantOf(issuer);
            return managers.computeIfAbsent(tenant.code() + "|" + tenant.issuer(), k -> managerFor(tenant));
        } catch (Exception e) {
            return reject("Token không hợp lệ");
        }
    }

    private TenantView tenantOf(String issuer) {
        String path = URI.create(issuer).getPath();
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

    private AuthenticationManager managerFor(TenantView tenant) {
        JWKSource<SecurityContext> source = (selector, context) ->
                selector.select(new JWKSet(new ArrayList<JWK>(keys.publicKeys(tenant.code()))));
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.ES256, source));
        NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(tenant.issuer()),
                jwt -> jwt.getAudience() != null && jwt.getAudience().contains(VerificationKeysApi.AUDIENCE)
                        ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(
                                new OAuth2Error("invalid_token",
                                        "sai audience", null)),
                revocation));
        JwtAuthenticationProvider provider = new JwtAuthenticationProvider(decoder);
        // Chưa có quyền theo scope; vai trò/permission của nhân viên sẽ được ánh xạ ở đây khi có realm staff.
        provider.setJwtAuthenticationConverter(jwt -> new JwtAuthenticationToken(jwt, List.of(), jwt.getSubject()));
        return new ProviderManager(provider);
    }

    private static AuthenticationManager reject(String message) {
        return authentication -> {
            throw new InvalidBearerTokenException(message);
        };
    }
}
