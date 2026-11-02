package vn.hsr.ticket.identity.token.infrastructure.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Khoá EC P-256 sinh lúc khởi động, chỉ cho local và test ({@code identity.signing.provider=local}): khởi động lại là
 * mọi token cũ mất hiệu lực, và mỗi pod một khoá riêng nên không dùng được khi chạy nhiều pod.
 */
public class LocalSigningKeyProvider implements SigningKeyProvider {

    private final String keyIdPrefix;
    /** Mỗi tiến trình một hậu tố riêng: hai pod không bao giờ dùng chung kid cho hai khoá khác nhau. */
    private final String instanceSuffix = Long.toHexString(new java.security.SecureRandom().nextLong() & 0xffffffffL);
    private final Map<String, ECKey> keys = new ConcurrentHashMap<>();

    public LocalSigningKeyProvider(String keyId) {
        this.keyIdPrefix = keyId;
    }

    @Override
    public ActiveKey signingKey(String tenantCode) {
        ECKey key = activeKey(tenantCode);
        try {
            return new ActiveKey(key.getKeyID(), new ECDSASigner(key));
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Khoá có phần riêng, để test tự ký token. */
    public ECKey activeKey(String tenantCode) {
        return keys.computeIfAbsent(tenantCode, code -> {
            try {
                return new ECKeyGenerator(Curve.P_256).keyID(keyIdPrefix + "-" + code + "-" + instanceSuffix).generate();
            } catch (JOSEException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    @Override
    public List<ECKey> publicKeys(String tenantCode) {
        return List.of(activeKey(tenantCode).toPublicJWK());
    }
}
