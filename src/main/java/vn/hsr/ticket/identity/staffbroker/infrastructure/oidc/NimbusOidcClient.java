package vn.hsr.ticket.identity.staffbroker.infrastructure.oidc;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriComponentsBuilder;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.domain.LogoutSubject;
import vn.hsr.ticket.identity.staffbroker.domain.OidcClientPort;
import vn.hsr.ticket.identity.staffbroker.domain.StaffIdentity;

/**
 * OIDC authorization code + PKCE với authentik; xác thực client bằng client_secret_basic (authentik từ chối
 * client_secret_post với provider này khi đã thử thật). Discovery cache 10 phút, JWKS do Nimbus tự cache. Secret client lấy
 * từ cấu hình (TODO(vault): đọc theo {@code client_secret_ref}). Không ghi log token, code hay claim.
 */
public class NimbusOidcClient implements OidcClientPort {

    private static final Logger LOG = LoggerFactory.getLogger(NimbusOidcClient.class);
    private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);
    private static final String BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";
    private static final ParameterizedTypeReference<Map<String, Object>> JSON_MAP = new ParameterizedTypeReference<>() { };

    private record Discovery(String issuer, String authorizationEndpoint, String tokenEndpoint, String jwksUri,
                             Instant fetchedAt) {
    }

    private final RestClient http;
    private final String clientSecret;
    private final ConcurrentHashMap<String, Discovery> discoveries = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, NimbusJwtDecoder> decoders = new ConcurrentHashMap<>();

    public NimbusOidcClient(String clientSecret) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(3000);
        factory.setReadTimeout(5000);
        this.http = RestClient.builder().requestFactory(factory).build();
        this.clientSecret = clientSecret;
    }

    @Override
    public String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce,
                                   String codeChallenge) {
        Discovery d = discovery(idp);
        return UriComponentsBuilder.fromUriString(d.authorizationEndpoint())
                .queryParam("response_type", "code").queryParam("client_id", idp.clientId())
                .queryParam("redirect_uri", redirectUri).queryParam("scope", String.join(" ", scopes(idp)))
                .queryParam("state", state).queryParam("nonce", nonce).queryParam("code_challenge", codeChallenge)
                .queryParam("code_challenge_method", "S256").build().encode().toUriString();
    }//nDF-qctSULCkg_mafjWyEkRZSPmqEu4vepZfrDc7YtM

    @Override
    public StaffIdentity exchange(IdpConfigView idp, String redirectUri, String code, String codeVerifier,
                                  String expectedNonce) {
        Discovery d = discovery(idp);
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("redirect_uri", redirectUri);
        form.add("code_verifier", codeVerifier);
        Map<String, Object> response;
        try {
            response = http.post().uri(URI.create(d.tokenEndpoint())).contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .headers(h -> h.setBasicAuth(formEncode(idp.clientId()), formEncode(clientSecret)))
                    .body(form).retrieve().body(JSON_MAP);
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().is4xxClientError()) {
                throw new DomainException(IdentityError.UNAUTHENTICATED);
            }
            LOG.warn("IdP token endpoint lỗi: {}", e.getStatusCode());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        } catch (RestClientException e) {
            LOG.warn("Không gọi được IdP token endpoint: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
        Object idToken = response == null ? null : response.get("id_token");
        if (!(idToken instanceof String raw) || raw.isBlank()) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        Jwt jwt = decode(d, idp, raw, expectedNonce);
        return identityOf(jwt, idp);
    }

    @Override
    public LogoutSubject verifyLogoutToken(IdpConfigView idp, String logoutToken) {
        if (logoutToken == null || logoutToken.isBlank()) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        Discovery d = discovery(idp);
        Jwt jwt = decode(d, idp, logoutToken, null);
        Object events = jwt.getClaim("events");
        if (!(events instanceof Map<?, ?> map) || !map.containsKey(BACKCHANNEL_EVENT) || jwt.getClaim("nonce") != null
                || jwt.getSubject() == null) {
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        return new LogoutSubject(d.issuer(), jwt.getSubject());
    }

    /** RFC 6749 §2.3.1: id và secret được form-urlencode trước khi ghép Basic. */
    private static String formEncode(String value) {
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private Jwt decode(Discovery d, IdpConfigView idp, String raw, String expectedNonce) {
        OAuth2TokenValidator<Jwt> audience = token -> token.getAudience() != null
                && token.getAudience().contains(idp.clientId())
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "aud", null));
        OAuth2TokenValidator<Jwt> nonce = token -> expectedNonce == null
                || expectedNonce.equals(token.getClaimAsString("nonce"))
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "nonce", null));
        NimbusJwtDecoder decoder = decoders.computeIfAbsent(d.jwksUri(), uri -> NimbusJwtDecoder.withJwkSetUri(uri)
                .jwsAlgorithm(SignatureAlgorithm.RS256).jwsAlgorithm(SignatureAlgorithm.ES256).build());
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(d.issuer()),
                audience, nonce));
        try {
            return decoder.decode(raw);
        } catch (JwtException e) {
            LOG.warn("id_token/logout_token không hợp lệ: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
    }

    private StaffIdentity identityOf(Jwt jwt, IdpConfigView idp) {
        Map<String, String> m = idp.attributeMapping();
        return new StaffIdentity(jwt.getIssuer() == null ? null : jwt.getIssuer().toString(), jwt.getSubject(),
                jwt.getClaimAsString(m.getOrDefault("displayName", "name")),
                jwt.getClaimAsString(m.getOrDefault("employeeCode", "employee_code")),
                jwt.getClaimAsString(m.getOrDefault("department", "department")),
                strings(jwt.getClaim(m.getOrDefault("groups", "groups"))), strings(jwt.getClaim("amr")));
    }

    private static List<String> strings(Object claim) {
        if (claim instanceof List<?> list) {
            return list.stream().filter(String.class::isInstance).map(String.class::cast).toList();
        }
        return List.of();
    }

    private static Set<String> scopes(IdpConfigView idp) {
        return idp.scopes().isEmpty() ? Set.of("openid", "profile") : new java.util.LinkedHashSet<>(idp.scopes());
    }

    private Discovery discovery(IdpConfigView idp) {
        Discovery cached = discoveries.get(idp.issuerUrl());
        if (cached != null && cached.fetchedAt().plus(DISCOVERY_TTL).isAfter(Instant.now())) {
            return cached;
        }
        String base = idp.issuerUrl().endsWith("/") ? idp.issuerUrl() : idp.issuerUrl() + "/";
        try {
            Map<String, Object> doc = http.get().uri(URI.create(base + ".well-known/openid-configuration"))
                    .retrieve().body(JSON_MAP);
            Discovery d = new Discovery((String) doc.get("issuer"), (String) doc.get("authorization_endpoint"),
                    (String) doc.get("token_endpoint"), (String) doc.get("jwks_uri"), Instant.now());
            if (d.issuer() == null || d.authorizationEndpoint() == null || d.tokenEndpoint() == null
                    || d.jwksUri() == null) {
                throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
            }
            discoveries.put(idp.issuerUrl(), d);
            return d;
        } catch (RestClientException | NullPointerException e) {
            if (cached != null) {
                return cached;
            }
            LOG.warn("Không lấy được OIDC discovery: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
    }
}
