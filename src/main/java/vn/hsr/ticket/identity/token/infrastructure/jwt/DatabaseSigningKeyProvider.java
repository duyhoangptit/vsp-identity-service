package vn.hsr.ticket.identity.token.infrastructure.jwt;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyUse;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.token.domain.SigningKey;
import vn.hsr.ticket.identity.token.domain.SigningKeyRepository;

/**
 * Khoá theo bảng {@code signing_key} (CLAUDE.md mục 5.4): JWKS gồm khoá PENDING, ACTIVE, VERIFY_ONLY; ký bằng khoá ACTIVE
 * qua bộ ký do {@code signers} dựng từ {@code private_key_ref} (Vault Transit). Mỗi pod cache theo realm và đọc lại sau
 * {@code refresh}; các mốc xoay khoá đã cộng thêm khoảng này ({@code KeyRotationTimings}). DB lỗi lúc đọc lại thì giữ
 * bản cũ (ghi WARN) để xác minh token không hỏng theo; chưa có bản nào thì ném lỗi.
 */
public class DatabaseSigningKeyProvider implements SigningKeyProvider {

    private static final Logger LOG = LoggerFactory.getLogger(DatabaseSigningKeyProvider.class);

    private record Snapshot(List<ECKey> publicKeys, ActiveKey active, Instant loadedAt) {
    }

    private final SigningKeyRepository repository;
    private final TenantApi tenants;
    private final Function<String, JWSSigner> signers;
    private final Clock clock;
    private final Duration refresh;
    private final Map<String, Snapshot> byTenant = new ConcurrentHashMap<>();
    private final Map<String, ECKey> parsed = new ConcurrentHashMap<>();

    public DatabaseSigningKeyProvider(SigningKeyRepository repository, TenantApi tenants,
                                      Function<String, JWSSigner> signers, Clock clock, Duration refresh) {
        this.repository = repository;
        this.tenants = tenants;
        this.signers = signers;
        this.clock = clock;
        this.refresh = refresh;
    }

    @Override
    public ActiveKey signingKey(String tenantCode) {
        ActiveKey active = snapshot(tenantCode).active();
        if (active == null) {
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE, "Realm chưa có khoá ký");
        }
        return active;
    }

    @Override
    public List<ECKey> publicKeys(String tenantCode) {
        return snapshot(tenantCode).publicKeys();
    }

    private Snapshot snapshot(String tenantCode) {
        Snapshot cached = byTenant.get(tenantCode);
        Instant now = clock.instant();
        if (cached != null && now.isBefore(cached.loadedAt().plus(refresh))) {
            return cached;
        }
        try {
            Snapshot loaded = load(tenantCode, cached, now);
            byTenant.put(tenantCode, loaded);
            return loaded;
        } catch (RuntimeException e) {
            if (cached == null || e instanceof DomainException d && d.error() == IdentityError.NOT_FOUND) {
                throw e;
            }
            LOG.warn("Không đọc lại được khoá ký của realm {}, dùng bản đã nạp: {}", tenantCode,
                    e.getClass().getSimpleName());
            Snapshot stale = new Snapshot(cached.publicKeys(), cached.active(), now);
            byTenant.put(tenantCode, stale);
            return stale;
        }
    }

    private Snapshot load(String tenantCode, Snapshot previous, Instant now) {
        List<SigningKey> keys = repository.findPublished(tenants.requireByCode(tenantCode).id());
        List<ECKey> publicKeys = keys.stream().map(this::publicKey).toList();
        ActiveKey active = keys.stream().filter(k -> k.status() == SigningKey.Status.ACTIVE).findFirst()
                .map(k -> previous != null && previous.active() != null && previous.active().kid().equals(k.kid())
                        ? previous.active() : new ActiveKey(k.kid(), signers.apply(k.privateKeyRef())))
                .orElse(null);
        return new Snapshot(publicKeys, active, now);
    }

    private ECKey publicKey(SigningKey key) {
        return parsed.computeIfAbsent(key.kid(), kid -> toJwk(kid, key.publicKeyPem()));
    }

    public static ECKey toJwk(String kid, String pem) {
        try {
            String base64 = pem.replaceAll("-----(BEGIN|END) PUBLIC KEY-----", "").replaceAll("\\s", "");
            var publicKey = (ECPublicKey) KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(base64)));
            return new ECKey.Builder(Curve.P_256, publicKey).keyID(kid).keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES256).build();
        } catch (java.security.GeneralSecurityException | IllegalArgumentException | ClassCastException e) {
            throw new IllegalStateException("Khoá công khai của " + kid + " không phải EC P-256 hợp lệ", e);
        }
    }
}
