package vn.hsr.ticket.identity.token.infrastructure.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.policy.application.TenantQueryService;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.support.Fakes;
import vn.hsr.ticket.identity.token.domain.SigningKey;
import vn.hsr.ticket.identity.token.domain.SigningKeyRepository;

class DatabaseSigningKeyProviderTest {

    private static final int STAFF_ID = 2;

    private final Fakes.MutableClock clock = new Fakes.MutableClock();
    private final List<SigningKey> rows = new ArrayList<>();
    private final Map<String, ECKey> privateKeys = new HashMap<>();
    private int reads;
    private boolean dbDown;
    private final SigningKeyRepository repository = new SigningKeyRepository() {
        @Override
        public List<SigningKey> findPublished(int tenantId) {
            reads++;
            if (dbDown) {
                throw new IllegalStateException("DB lỗi (giả lập)");
            }
            return rows.stream().filter(k -> k.tenantId() == tenantId && k.published()).toList();
        }

        @Override
        public List<SigningKey> lockPublished(int tenantId) {
            return findPublished(tenantId);
        }

        @Override
        public void insert(SigningKey key) {
            rows.add(key);
        }

        @Override
        public void update(SigningKey key) {
            rows.replaceAll(k -> k.kid().equals(key.kid()) ? key : k);
        }
    };
    private final DatabaseSigningKeyProvider provider = new DatabaseSigningKeyProvider(repository,
            new TenantQueryService(new Fakes.MemoryTenantRepository(), clock, Duration.ofSeconds(60)),
            ref -> {
                try {
                    return new ECDSASigner(privateKeys.get(ref));
                } catch (JOSEException e) {
                    throw new IllegalStateException(e);
                }
            }, clock, Duration.ofSeconds(30));

    private ECKey add(String kid, SigningKey.Status status) throws JOSEException {
        ECKey key = new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
        privateKeys.put("ref-" + kid, key);
        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(key.toECPublicKey().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        rows.add(new SigningKey(STAFF_ID, kid, pem, "ref-" + kid, status, Instant.EPOCH, Instant.EPOCH, null, null));
        return key;
    }

    private static boolean signedBy(ProviderSigned signed, ECKey key) throws JOSEException {
        return signed.jws().verify(new ECDSAVerifier(key.toPublicJWK()));
    }

    private record ProviderSigned(String kid, JWSObject jws) {
    }

    private ProviderSigned sign() throws JOSEException {
        var active = provider.signingKey("STAFF");
        JWSObject jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(active.kid()).build(),
                new Payload("{}"));
        jws.sign(active.signer());
        return new ProviderSigned(active.kid(), jws);
    }

    @Test
    void jwks_gom_khoa_cho_khoa_dang_ky_va_khoa_chi_xac_minh() throws Exception {
        add("v1", SigningKey.Status.VERIFY_ONLY);
        ECKey active = add("v2", SigningKey.Status.ACTIVE);
        add("v3", SigningKey.Status.PENDING);
        add("v0", SigningKey.Status.RETIRED);

        assertThat(provider.publicKeys("STAFF")).extracting(ECKey::getKeyID).containsExactly("v1", "v2", "v3");
        assertThat(provider.publicKeys("STAFF")).allSatisfy(k -> {
            assertThat(k.isPrivate()).isFalse();
            assertThat(k.getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        });
        ProviderSigned signed = sign();
        assertThat(signed.kid()).isEqualTo("v2");
        assertThat(signedBy(signed, active)).isTrue();
    }

    @Test
    void doc_lai_sau_chu_ky_lam_moi() throws Exception {
        add("v1", SigningKey.Status.ACTIVE);
        provider.publicKeys("STAFF");
        rows.clear();
        ECKey next = add("v2", SigningKey.Status.ACTIVE);

        assertThat(sign().kid()).isEqualTo("v1");
        clock.advance(Duration.ofSeconds(30));
        ProviderSigned signed = sign();

        assertThat(signed.kid()).isEqualTo("v2");
        assertThat(signedBy(signed, next)).isTrue();
    }

    @Test
    void db_loi_luc_doc_lai_thi_giu_ban_cu() throws Exception {
        add("v1", SigningKey.Status.ACTIVE);
        provider.publicKeys("STAFF");
        dbDown = true;
        clock.advance(Duration.ofSeconds(31));

        assertThat(provider.publicKeys("STAFF")).extracting(ECKey::getKeyID).containsExactly("v1");
        assertThat(sign().kid()).isEqualTo("v1");
        // Bản cũ được gia hạn một chu kỳ: không đọc DB lại liên tục khi DB đang lỗi.
        int before = reads;
        provider.publicKeys("STAFF");
        assertThat(reads).isEqualTo(before);
    }

    @Test
    void chua_co_khoa_dang_ky_tra_503_va_tenant_la_tra_404() throws Exception {
        add("v1", SigningKey.Status.PENDING);

        assertThatThrownBy(() -> provider.signingKey("STAFF"))
                .satisfies(e -> assertThat(((DomainException) e).error())
                        .isEqualTo(IdentityError.DEPENDENCY_UNAVAILABLE));
        assertThatThrownBy(() -> provider.publicKeys("la"))
                .satisfies(e -> assertThat(((DomainException) e).error()).isEqualTo(IdentityError.NOT_FOUND));
    }

    @Test
    void db_loi_khi_chua_nap_lan_nao_thi_bao_loi() {
        dbDown = true;

        assertThatThrownBy(() -> provider.publicKeys("STAFF")).isInstanceOf(IllegalStateException.class);
    }
}
