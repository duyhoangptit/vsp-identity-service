package vn.hsr.ticket.identity.device.infrastructure.crypto;

import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import vn.hsr.ticket.identity.device.domain.DeviceKeyVerifierPort;

/** Xác minh bằng JCA của JDK: chỉ nhận EC P-256, chữ ký SHA256withECDSA dạng DER. */
public class JcaDeviceKeyVerifier implements DeviceKeyVerifierPort {

    private final ECParameterSpec p256;

    public JcaDeviceKeyVerifier() {
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            this.p256 = params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("JDK không hỗ trợ secp256r1", e);
        }
    }

    @Override
    public boolean isSupported(byte[] spkiPublicKey) {
        return parse(spkiPublicKey) != null;
    }

    @Override
    public boolean verify(byte[] spkiPublicKey, byte[] message, byte[] derSignature) {
        PublicKey key = parse(spkiPublicKey);
        if (key == null || message == null || derSignature == null) {
            return false;
        }
        try {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initVerify(key);
            signature.update(message);
            return signature.verify(derSignature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Trả khoá nếu là EC P-256, ngược lại {@code null}. */
    private PublicKey parse(byte[] spki) {
        if (spki == null) {
            return null;
        }
        try {
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
            if (key instanceof ECPublicKey ec && ec.getParams().getCurve().equals(p256.getCurve())) {
                return key;
            }
            return null;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return null;
        }
    }
}
