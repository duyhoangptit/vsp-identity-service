package vn.hsr.ticket.identity.token.infrastructure.jwt;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.token.domain.AccessClaims;

class NimbusAccessTokenIssuerTest {

    private final LocalSigningKeyProvider keys = new LocalSigningKeyProvider("test-1");
    private final NimbusAccessTokenIssuer issuer = new NimbusAccessTokenIssuer(keys);
    private final UUID userId = UUID.randomUUID();
    private final UUID sessionId = UUID.randomUUID();

    private SignedJWT issue() throws Exception {
        return issue("ticket-customer");
    }

    private SignedJWT issue(String tenant) throws Exception {
        Instant now = Instant.ofEpochSecond(1_800_000_100L);
        String token = issuer.issue(tenant, new AccessClaims("https://id.test/t/ticket-customer", userId, sessionId, "APP",
                "1", List.of("otp"), Instant.ofEpochSecond(1_800_000_000L), now, now.plusSeconds(900), "jti-1"));
        return SignedJWT.parse(token);
    }

    @Test
    void token_ky_dung_claim_theo_muc_5_1() throws Exception {
        SignedJWT jwt = issue();
        assertThat(jwt.verify(new ECDSAVerifier(keys.activeKey("ticket-customer").toPublicJWK()))).isTrue();
        var claims = jwt.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo("https://id.test/t/ticket-customer");
        assertThat(claims.getSubject()).isEqualTo(userId.toString());
        assertThat(claims.getAudience()).containsExactly("ticket-platform");
        assertThat(claims.getJWTID()).isEqualTo("jti-1");
        assertThat(claims.getStringClaim("sid")).isEqualTo(sessionId.toString());
        assertThat(claims.getStringClaim("chn")).isEqualTo("APP");
        assertThat(claims.getStringClaim("acr")).isEqualTo("1");
        assertThat(claims.getStringListClaim("amr")).containsExactly("otp");
        assertThat(claims.getLongClaim("auth_time")).isEqualTo(1_800_000_000L);
        assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(jwt.getHeader().getKeyID()).isEqualTo(keys.activeKey("ticket-customer").getKeyID());
    }

    @Test
    void token_khong_con_claim_tenant_va_channel() throws Exception {
        var claims = issue().getJWTClaimsSet();
        assertThat(claims.getClaim("tenant")).isNull();
        assertThat(claims.getClaim("channel")).isNull();
    }

    @Test
    void token_cua_realm_nay_khong_xac_minh_duoc_bang_khoa_realm_khac() throws Exception {
        SignedJWT jwt = issue("ticket-staff");
        assertThat(jwt.verify(new ECDSAVerifier(keys.activeKey("ticket-staff").toPublicJWK()))).isTrue();
        assertThat(jwt.verify(new ECDSAVerifier(keys.activeKey("ticket-customer").toPublicJWK()))).isFalse();
    }

    @Test
    void token_nhan_vien_co_roles_perms_attrs_token_khach_thi_khong() throws Exception {
        Instant now = Instant.ofEpochSecond(1_800_000_100L);
        var staff = new vn.hsr.ticket.identity.token.domain.StaffClaims(List.of("COUNTER_AGENT"),
                List.of("ticket.booking.sell_counter", "ticket.booking.view"), java.util.Map.of("branchIds", List.of("HNI")));
        var claims = SignedJWT.parse(issuer.issue("ticket-staff", new AccessClaims("https://id.test/t/ticket-staff",
                userId, sessionId, "BO", "2", List.of("fed", "mfa"), now, now, now.plusSeconds(900), "jti-2", staff)))
                .getJWTClaimsSet();

        assertThat(claims.getStringListClaim("roles")).containsExactly("COUNTER_AGENT");
        assertThat(claims.getStringListClaim("perms")).containsExactly("ticket.booking.sell_counter", "ticket.booking.view");
        assertThat(claims.getJSONObjectClaim("attrs")).containsEntry("branchIds", List.of("HNI"));

        var customer = issue().getJWTClaimsSet();
        assertThat(customer.getClaim("roles")).isNull();
        assertThat(customer.getClaim("perms")).isNull();
        assertThat(customer.getClaim("attrs")).isNull();
    }

    @Test
    void phien_han_che_co_claim_scope_phien_thuong_thi_khong() throws Exception {
        Instant now = Instant.ofEpochSecond(1_800_000_100L);
        var limited = SignedJWT.parse(issuer.issue("ticket-customer", new AccessClaims(
                "https://id.test/t/ticket-customer", userId, sessionId, "MOMO", "1", List.of("fed"), now, now,
                now.plusSeconds(900), "jti-3", null, "booking:self"))).getJWTClaimsSet();

        assertThat(limited.getStringClaim("scope")).isEqualTo("booking:self");
        assertThat(issue().getJWTClaimsSet().getClaim("scope")).isNull();
    }
}
