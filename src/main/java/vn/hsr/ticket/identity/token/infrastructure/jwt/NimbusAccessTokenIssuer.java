package vn.hsr.ticket.identity.token.infrastructure.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.util.Date;
import vn.hsr.ticket.identity.token.domain.AccessClaims;
import vn.hsr.ticket.identity.token.domain.AccessTokenIssuerPort;

/**
 * Ký access token ES256. Claims theo mục 5.1: iss, sub, aud, jti, iat, exp, sid, chn, acr, amr, auth_time; token nhân
 * viên thêm roles, perms, attrs.
 */
public class NimbusAccessTokenIssuer implements AccessTokenIssuerPort {

    private final SigningKeyProvider keys;

    public NimbusAccessTokenIssuer(SigningKeyProvider keys) {
        this.keys = keys;
    }

    @Override
    public String issue(String tenantCode, AccessClaims c) {
        try {
            var key = keys.activeKey(tenantCode);
            JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                    .issuer(c.issuer())
                    .subject(c.subject().toString())
                    .audience(AccessClaims.AUDIENCE)
                    .jwtID(c.jwtId())
                    .issueTime(Date.from(c.issuedAt()))
                    .expirationTime(Date.from(c.expiresAt()))
                    .claim("sid", c.sessionId().toString())
                    .claim("chn", c.channel())
                    .claim("acr", c.acr())
                    .claim("amr", c.amr())
                    .claim("auth_time", c.authTime().getEpochSecond());
            if (c.scope() != null) {
                builder.claim("scope", c.scope());
            }
            if (c.staff() != null) {
                builder.claim("roles", c.staff().roles())
                        .claim("perms", c.staff().perms())
                        .claim("attrs", c.staff().attrs());
            }
            JWTClaimsSet claims = builder.build();
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID()).type(
                            com.nimbusds.jose.JOSEObjectType.JWT).build(), claims);
            jwt.sign(new ECDSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Không ký được access token", e);
        }
    }
}
