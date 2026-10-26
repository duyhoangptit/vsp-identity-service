package vn.hsr.ticket.identity.federation.infrastructure.oidc;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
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
import vn.hsr.ticket.identity.federation.api.OidcClientApi;
import java.util.function.Function;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * OIDC authorization code + PKCE; xác thực client bằng client_secret_basic (authentik từ chối client_secret_post với
 * provider này khi đã thử thật). Discovery cache 10 phút, JWKS do Nimbus tự cache. Secret client do {@code secrets} chọn
 * theo IdP (TODO(vault): đọc theo {@code client_secret_ref}). Không ghi log token, code hay claim.
 * <p>
 * Decoder được cache theo IdP (issuer + client) với bộ kiểm cố định (issuer, aud); nonce khác nhau mỗi lần nên kiểm
 * riêng sau khi giải mã, không gắn vào decoder dùng chung (tránh request song song ghi đè bộ kiểm của nhau).
 */
public class NimbusOidcClient implements OidcClientApi {

    private static final Logger LOG = LoggerFactory.getLogger(NimbusOidcClient.class);
    private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);
    private static final String BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";
    private static final ParameterizedTypeReference<Map<String, Object>> JSON_MAP = new ParameterizedTypeReference<>() { };

    private record Discovery(String issuer, String authorizationEndpoint, String tokenEndpoint, String jwksUri,
                             Instant fetchedAt) {
    }

    private final RestClient http;
    private final Function<IdpConfigView, String> secrets;
    private final ConcurrentHashMap<String, Discovery> discoveries = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, NimbusJwtDecoder> decoders = new ConcurrentHashMap<>();

    /** @param secrets client secret của từng IdP (authentik, từng đối tác); rỗng/null thì đổi code bị IdP từ chối */
    public NimbusOidcClient(Function<IdpConfigView, String> secrets) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(3000);
        factory.setReadTimeout(5000);
        this.http = RestClient.builder().requestFactory(factory).build();
        this.secrets = secrets;
    }

    @Override
    public String authorizationUrl(IdpConfigView idp, String redirectUri, String state, String nonce,
                                   String codeChallenge, boolean forceReauthentication) {
        Discovery d = discovery(idp);
        UriComponentsBuilder url = UriComponentsBuilder.fromUriString(d.authorizationEndpoint())
                .queryParam("response_type", "code").queryParam("client_id", idp.clientId())
                .queryParam("redirect_uri", redirectUri).queryParam("scope", String.join(" ", scopes(idp)))
                .queryParam("state", state).queryParam("nonce", nonce).queryParam("code_challenge", codeChallenge)
                .queryParam("code_challenge_method", "S256");
        if (forceReauthentication) {
            url.queryParam("prompt", "login").queryParam("max_age", 0);
        }
        return url.build().encode().toUriString();
    }

    @Override
    public OidcIdentity exchange(IdpConfigView idp, String redirectUri, String code, String codeVerifier,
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
                    .headers(h -> h.setBasicAuth(formEncode(idp.clientId()), formEncode(secretOf(idp))))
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
        return new OidcIdentity(jwt.getIssuer() == null ? null : jwt.getIssuer().toString(), jwt.getSubject(),
                jwt.getClaims());
    }

    private String secretOf(IdpConfigView idp) {
        String secret = secrets.apply(idp);
        return secret == null ? "" : secret;
    }

    @Override
    public OidcIdentity verifyLogoutToken(IdpConfigView idp, String logoutToken) {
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
        return new OidcIdentity(d.issuer(), jwt.getSubject(), Map.of());
    }

    /** RFC 6749 §2.3.1: id và secret được form-urlencode trước khi ghép Basic. */
    private static String formEncode(String value) {
        return java.net.URLEncoder.encode(value, java.nio.charset.StandardCharsets.UTF_8);
    }

    private Jwt decode(Discovery d, IdpConfigView idp, String raw, String expectedNonce) {
        NimbusJwtDecoder decoder = decoders.computeIfAbsent(d.issuer() + "|" + d.jwksUri() + "|" + idp.clientId(),
                k -> decoderFor(d, idp.clientId()));
        Jwt jwt;
        try {
            jwt = decoder.decode(raw);
        } catch (JwtException e) {
            LOG.warn("id_token/logout_token không hợp lệ: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        if (expectedNonce != null && !expectedNonce.equals(jwt.getClaimAsString("nonce"))) {
            LOG.warn("id_token sai nonce");
            throw new DomainException(IdentityError.UNAUTHENTICATED);
        }
        return jwt;
    }

    private static NimbusJwtDecoder decoderFor(Discovery d, String clientId) {
        OAuth2TokenValidator<Jwt> audience = token -> token.getAudience() != null
                && token.getAudience().contains(clientId)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "aud", null));
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(d.jwksUri())
                .jwsAlgorithm(SignatureAlgorithm.RS256).jwsAlgorithm(SignatureAlgorithm.ES256).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(d.issuer()),
                audience));
        return decoder;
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
