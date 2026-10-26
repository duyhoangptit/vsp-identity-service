package vn.hsr.ticket.identity.auth.infrastructure.social;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import vn.hsr.ticket.identity.auth.domain.SocialIdentity;
import vn.hsr.ticket.identity.auth.domain.SocialTokenVerifierPort;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Kiểm id_token Google/Apple bằng Nimbus: chữ ký RS256/ES256 theo JWKS của provider (có cache), {@code exp} (lệch
 * đồng hồ mặc định 60 giây), {@code iss} thuộc danh sách của provider, {@code aud} là một client id đã cấu hình,
 * {@code nonce} khớp (Apple: SHA-256 hex của nonce thô). Không log token hay claim.
 */
public class NimbusSocialTokenVerifier implements SocialTokenVerifierPort {

    private static final Logger LOG = LoggerFactory.getLogger(NimbusSocialTokenVerifier.class);

    /**
     * @param issuers     giá trị {@code iss} chấp nhận
     * @param audiences   client id của app (Android, iOS, web); rỗng thì provider coi như chưa cấu hình
     * @param nonceHashed {@code true} nếu id_token chứa SHA-256 hex của nonce (Apple)
     */
    public record ProviderConfig(Set<String> issuers, Set<String> audiences, boolean nonceHashed,
                                 JWKSource<SecurityContext> keys) {
    }

    private final Map<String, ProviderConfig> providers;

    public NimbusSocialTokenVerifier(Map<String, ProviderConfig> providers) {
        this.providers = Map.copyOf(providers);
    }

    @Override
    public SocialIdentity verify(String provider, String idToken, String nonce) {
        ProviderConfig config = providers.get(provider);
        if (config == null || config.audiences().isEmpty()) {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE, "Chưa cấu hình đăng nhập " + provider);
        }
        JWTClaimsSet claims;
        try {
            DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
            processor.setJWSKeySelector(new JWSVerificationKeySelector<>(Set.of(JWSAlgorithm.RS256,
                    JWSAlgorithm.ES256), config.keys()));
            processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(null, null,
                    Set.of("iss", "sub", "aud", "exp", "iat", "nonce")));
            claims = processor.process(idToken, null);
        } catch (KeySourceException e) {
            LOG.warn("Không lấy được JWKS của {}: {}", provider, e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        } catch (ParseException | BadJOSEException | JOSEException e) {
            LOG.info("id_token {} không hợp lệ: {}", provider, e.getClass().getSimpleName());
            throw new DomainException(IdentityError.INVALID_CREDENTIALS);
        }
        if (!config.issuers().contains(claims.getIssuer())
                || Collections.disjoint(claims.getAudience(), config.audiences())
                || !nonceMatches(claims, nonce, config.nonceHashed())) {
            LOG.info("id_token {} sai iss, aud hoặc nonce", provider);
            throw new DomainException(IdentityError.INVALID_CREDENTIALS);
        }
        return new SocialIdentity(provider, claims.getIssuer(), claims.getSubject(), stringClaim(claims, "email"),
                booleanClaim(claims.getClaim("email_verified")));
    }

    private static boolean nonceMatches(JWTClaimsSet claims, String nonce, boolean hashed) {
        String actual = stringClaim(claims, "nonce");
        if (actual == null || nonce == null) {
            return false;
        }
        String expected = hashed ? sha256Hex(nonce) : nonce;
        return MessageDigest.isEqual(actual.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8));
    }

    /** Apple gửi {@code email_verified} dạng chuỗi "true"/"false", Google dạng boolean. */
    private static boolean booleanClaim(Object value) {
        return value instanceof Boolean b ? b : value != null && Boolean.parseBoolean(value.toString());
    }

    private static String stringClaim(JWTClaimsSet claims, String name) {
        Object value = claims.getClaim(name);
        return value == null ? null : value.toString();
    }

    private static String sha256Hex(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
