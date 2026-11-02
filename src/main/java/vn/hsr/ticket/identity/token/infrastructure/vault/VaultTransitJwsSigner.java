package vn.hsr.ticket.identity.token.infrastructure.vault;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;
import java.util.Set;

/** Bộ ký ES256 của Nimbus mà phép ký chạy trong Vault Transit; khoá riêng không có trong tiến trình. */
public class VaultTransitJwsSigner implements JWSSigner {

    /** Chữ ký ES256 dạng JWS: R||S, mỗi phần 32 byte. */
    private static final int ES256_SIGNATURE_LENGTH = 64;

    private final VaultTransitClient vault;
    private final String privateKeyRef;
    private final JCAContext jcaContext = new JCAContext();

    public VaultTransitJwsSigner(VaultTransitClient vault, String privateKeyRef) {
        this.vault = vault;
        this.privateKeyRef = privateKeyRef;
    }

    @Override
    public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
        if (!JWSAlgorithm.ES256.equals(header.getAlgorithm())) {
            throw new JOSEException("Chỉ hỗ trợ ES256");
        }
        byte[] signature = vault.sign(privateKeyRef, signingInput);
        if (signature.length != ES256_SIGNATURE_LENGTH) {
            throw new JOSEException("Chữ ký từ Vault không đúng định dạng JWS ES256");
        }
        return Base64URL.encode(signature);
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return Set.of(JWSAlgorithm.ES256);
    }

    @Override
    public JCAContext getJCAContext() {
        return jcaContext;
    }
}
