package vn.hsr.ticket.identity.auth.infrastructure.social;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

class NimbusSocialTokenVerifierTest {

    private static final String GOOGLE_ISS = "https://accounts.google.com";
    private static final String APPLE_ISS = "https://appleid.apple.com";
    private static final String ANDROID = "android-client.apps.googleusercontent.com";
    private static final String BUNDLE = "vn.hsr.ticket";
    private static final String NONCE = "nonce-raw-123";

    private final RSAKey key;
    private final RSAKey attacker;
    private final NimbusSocialTokenVerifier verifier;

    NimbusSocialTokenVerifierTest() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("k1").generate();
        attacker = new RSAKeyGenerator(2048).keyID("k1").generate();
        var keys = new ImmutableJWKSet<com.nimbusds.jose.proc.SecurityContext>(new JWKSet(key.toPublicJWK()));
        verifier = new NimbusSocialTokenVerifier(Map.of(
                "GOOGLE", new NimbusSocialTokenVerifier.ProviderConfig(Set.of(GOOGLE_ISS, "accounts.google.com"),
                        Set.of(ANDROID, "ios-client"), false, keys),
                "APPLE", new NimbusSocialTokenVerifier.ProviderConfig(Set.of(APPLE_ISS), Set.of(BUNDLE), true, keys),
                "OFF", new NimbusSocialTokenVerifier.ProviderConfig(Set.of(GOOGLE_ISS), Set.of(), false, keys)));
    }

    private String token(RSAKey signWith, String iss, String aud, String nonce, Instant exp, Map<String, Object> extra)
            throws Exception {
        var claims = new JWTClaimsSet.Builder().issuer(iss).subject("sub-1").audience(aud)
                .issueTime(Date.from(Instant.now())).expirationTime(Date.from(exp)).claim("nonce", nonce);
        extra.forEach(claims::claim);
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signWith.getKeyID()).build(),
                claims.build());
        jwt.sign(new RSASSASigner(signWith));
        return jwt.serialize();
    }

    private String google(String aud, String nonce) throws Exception {
        return token(key, GOOGLE_ISS, aud, nonce, Instant.now().plusSeconds(600),
                Map.of("email", "khach@gmail.com", "email_verified", true));
    }

    private static void assertError(Throwable t, IdentityError expected) {
        assertThat(t).isInstanceOfSatisfying(DomainException.class, e -> assertThat(e.error()).isEqualTo(expected));
    }

    @Test
    void id_token_google_hop_le() throws Exception {
        var identity = verifier.verify("GOOGLE", google(ANDROID, NONCE), NONCE);

        assertThat(identity.provider()).isEqualTo("GOOGLE");
        assertThat(identity.issuer()).isEqualTo(GOOGLE_ISS);
        assertThat(identity.subject()).isEqualTo("sub-1");
        assertThat(identity.email()).isEqualTo("khach@gmail.com");
        assertThat(identity.emailVerified()).isTrue();
    }

    @Test
    void id_token_apple_chua_sha256_cua_nonce_va_email_verified_dang_chuoi() throws Exception {
        String hashed = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(NONCE.getBytes(StandardCharsets.UTF_8)));
        String token = token(key, APPLE_ISS, BUNDLE, hashed, Instant.now().plusSeconds(600),
                Map.of("email", "abc@privaterelay.appleid.com", "email_verified", "true"));

        var identity = verifier.verify("APPLE", token, NONCE);

        assertThat(identity.issuer()).isEqualTo(APPLE_ISS);
        assertThat(identity.emailVerified()).isTrue();
        // Nonce thô trong token Apple (không băm) bị từ chối.
        String raw = token(key, APPLE_ISS, BUNDLE, NONCE, Instant.now().plusSeconds(600), Map.of());
        assertThatThrownBy(() -> verifier.verify("APPLE", raw, NONCE))
                .satisfies(e -> assertError(e, IdentityError.INVALID_CREDENTIALS));
    }

    @Test
    void sai_aud_iss_nonce_het_han_hoac_sai_khoa_deu_bi_tu_choi() throws Exception {
        for (String bad : new String[] {
                google("app-khac", NONCE),
                google(ANDROID, "nonce-khac"),
                token(key, "https://evil.example", ANDROID, NONCE, Instant.now().plusSeconds(600), Map.of()),
                token(key, GOOGLE_ISS, ANDROID, NONCE, Instant.now().minusSeconds(600), Map.of()),
                token(attacker, GOOGLE_ISS, ANDROID, NONCE, Instant.now().plusSeconds(600), Map.of()),
                "khong-phai-jwt"}) {
            assertThatThrownBy(() -> verifier.verify("GOOGLE", bad, NONCE))
                    .satisfies(e -> assertError(e, IdentityError.INVALID_CREDENTIALS));
        }
    }

    @Test
    void token_cua_google_khong_dung_duoc_cho_apple() throws Exception {
        assertThatThrownBy(() -> verifier.verify("APPLE", google(ANDROID, NONCE), NONCE))
                .satisfies(e -> assertError(e, IdentityError.INVALID_CREDENTIALS));
    }

    @Test
    void provider_chua_cau_hinh_client_id_tra_503() throws Exception {
        assertThatThrownBy(() -> verifier.verify("OFF", google(ANDROID, NONCE), NONCE))
                .satisfies(e -> assertError(e, IdentityError.DEPENDENCY_UNAVAILABLE));
        assertThatThrownBy(() -> verifier.verify("KHONG_CO", google(ANDROID, NONCE), NONCE))
                .satisfies(e -> assertError(e, IdentityError.DEPENDENCY_UNAVAILABLE));
    }
}
