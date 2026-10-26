package vn.hsr.ticket.identity.federation.infrastructure.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.federation.api.IdpConfigView;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** Chạy IdP giả bằng HttpServer của JDK, ký id_token RSA thật để kiểm chữ ký, iss, aud, nonce và hạn. */
class NimbusOidcClientTest {

    private static final String CLIENT_ID = "ticket-backoffice";
    private static final String NONCE = "nonce-1";

    private HttpServer server;
    private String issuer;
    private RSAKey signingKey;
    private volatile String idTokenToReturn;
    private IdpConfigView idp;
    private final NimbusOidcClient client = new NimbusOidcClient(idp -> "secret");

    @BeforeEach
    void start() throws Exception {
        signingKey = new RSAKeyGenerator(2048).keyID("k1").generate();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort() + "/application/o/ticket/";
        json("/application/o/ticket/.well-known/openid-configuration", () -> """
                {"issuer":"%s","authorization_endpoint":"%sauthorize","token_endpoint":"%stoken","jwks_uri":"%sjwks"}
                """.formatted(issuer, issuer, issuer, issuer));
        json("/application/o/ticket/jwks", () -> new JWKSet(signingKey.toPublicJWK()).toString());
        json("/application/o/ticket/token", () -> "{\"id_token\":\"" + idTokenToReturn + "\",\"access_token\":\"x\"}");
        server.start();
        idp = new IdpConfigView("AUTHENTIK", CLIENT_ID, "ref", issuer, List.of("openid", "profile", "groups"),
                Map.of());
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void json(String path, java.util.function.Supplier<String> body) {
        server.createContext(path, ex -> {
            byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
    }

    private String token(RSAKey key, String aud, String nonce, Instant exp, Map<String, Object> extra) throws Exception {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().issuer(issuer).subject("sub-1").audience(aud)
                .issueTime(Date.from(Instant.now())).expirationTime(Date.from(exp));
        if (nonce != null) {
            claims.claim("nonce", nonce);
        }
        extra.forEach(claims::claim);
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID())
                .type(JOSEObjectType.JWT).build(), claims.build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private static Map<String, Object> profile() {
        return Map.of("name", "Nguyễn Văn A", "employee_code", "NV001", "department", "OPS",
                "groups", List.of("ops-view"), "amr", List.of("pwd", "mfa"));
    }

    private static void assertUnauthenticated(Throwable t) {
        assertThat(t).isInstanceOfSatisfying(DomainException.class,
                e -> assertThat(e.error()).isEqualTo(IdentityError.UNAUTHENTICATED));
    }

    @Test
    void id_token_hop_le_tra_ve_danh_tinh_va_claim() throws Exception {
        idTokenToReturn = token(signingKey, CLIENT_ID, NONCE, Instant.now().plusSeconds(300), profile());

        var identity = client.exchange(idp, "http://cb", "code", "verifier", NONCE);

        assertThat(identity.subject()).isEqualTo("sub-1");
        assertThat(identity.issuer()).isEqualTo(issuer);
        assertThat(identity.claims()).containsEntry("name", "Nguyễn Văn A").containsEntry("employee_code", "NV001")
                .containsEntry("groups", List.of("ops-view"));
        assertThat(identity.claims()).containsEntry("amr", List.of("pwd", "mfa"));
    }

    @Test
    void nonce_sai_bi_tu_choi() throws Exception {
        idTokenToReturn = token(signingKey, CLIENT_ID, "nonce-khac", Instant.now().plusSeconds(300), profile());

        assertThatThrownBy(() -> client.exchange(idp, "http://cb", "code", "verifier", NONCE))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
    }

    @Test
    void audience_sai_bi_tu_choi() throws Exception {
        idTokenToReturn = token(signingKey, "ung-dung-khac", NONCE, Instant.now().plusSeconds(300), profile());

        assertThatThrownBy(() -> client.exchange(idp, "http://cb", "code", "verifier", NONCE))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
    }

    @Test
    void token_het_han_bi_tu_choi() throws Exception {
        idTokenToReturn = token(signingKey, CLIENT_ID, NONCE, Instant.now().minusSeconds(600), profile());

        assertThatThrownBy(() -> client.exchange(idp, "http://cb", "code", "verifier", NONCE))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
    }

    @Test
    void chu_ky_cua_khoa_la_bi_tu_choi() throws Exception {
        RSAKey attacker = new RSAKeyGenerator(2048).keyID("k1").generate();
        idTokenToReturn = token(attacker, CLIENT_ID, NONCE, Instant.now().plusSeconds(300), profile());

        assertThatThrownBy(() -> client.exchange(idp, "http://cb", "code", "verifier", NONCE))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
    }

    @Test
    void url_uy_quyen_co_pkce_s256_state_va_nonce() {
        String url = client.authorizationUrl(idp, "http://cb/callback", "st", "no", "chal", false);

        assertThat(url).startsWith(issuer + "authorize?").contains("response_type=code", "client_id=" + CLIENT_ID,
                "code_challenge=chal", "code_challenge_method=S256", "state=st", "nonce=no", "scope=openid%20profile%20groups")
                .doesNotContain("prompt=", "max_age=");
    }

    @Test
    void url_step_up_buoc_idp_xac_thuc_lai() {
        String url = client.authorizationUrl(idp, "http://cb/callback", "st", "no", "chal", true);

        assertThat(url).contains("prompt=login", "max_age=0", "code_challenge=chal", "state=st");
    }

    @Test
    void doc_auth_time_cua_id_token() throws Exception {
        var claims = new java.util.HashMap<String, Object>(profile());
        claims.put("auth_time", 1_800_000_000L);
        idTokenToReturn = token(signingKey, CLIENT_ID, NONCE, Instant.now().plusSeconds(300), claims);

        assertThat(client.exchange(idp, "http://cb", "code", "verifier", NONCE).claims().get("auth_time"))
                .isEqualTo(1_800_000_000L);
    }

    @Test
    void logout_token_hop_le_tra_ve_nguoi_dung() throws Exception {
        String logout = token(signingKey, CLIENT_ID, null, Instant.now().plusSeconds(300), Map.of("events",
                Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of())));

        var subject = client.verifyLogoutToken(idp, logout);

        assertThat(subject.subject()).isEqualTo("sub-1");
    }

    @Test
    void logout_token_thieu_events_hoac_co_nonce_bi_tu_choi() throws Exception {
        String noEvents = token(signingKey, CLIENT_ID, null, Instant.now().plusSeconds(300), Map.of());
        String withNonce = token(signingKey, CLIENT_ID, NONCE, Instant.now().plusSeconds(300), Map.of("events",
                Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of())));

        assertThatThrownBy(() -> client.verifyLogoutToken(idp, noEvents))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
        assertThatThrownBy(() -> client.verifyLogoutToken(idp, withNonce))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
    }

    @Test
    void nonce_kiem_rieng_tung_lan_khong_dinh_vao_decoder_dung_chung() throws Exception {
        idTokenToReturn = token(signingKey, CLIENT_ID, NONCE, Instant.now().plusSeconds(300), profile());
        client.exchange(idp, "http://cb", "code", "verifier", NONCE);

        // Decoder đã được cache sau lần trên; lần sau với nonce khác vẫn phải bị kiểm.
        assertThatThrownBy(() -> client.exchange(idp, "http://cb", "code", "verifier", "nonce-khac"))
                .satisfies(NimbusOidcClientTest::assertUnauthenticated);
        assertThat(client.exchange(idp, "http://cb", "code", "verifier", NONCE).subject()).isEqualTo("sub-1");
    }
}
