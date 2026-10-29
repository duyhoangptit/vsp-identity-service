package vn.hsr.ticket.identity.support;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/** Sinh khoá thiết bị giả cho test: đóng vai app di động (khoá EC, chữ ký ECDSA dạng DER). */
public final class TestDeviceKeys {

    private TestDeviceKeys() {
    }

    /** Khoá P-256, đúng thuật toán duy nhất server chấp nhận. */
    public static Key generate() {
        return generate("secp256r1");
    }

    /** Khoá EC theo tên curve bất kỳ (vd {@code secp384r1}) để test trường hợp bị từ chối. */
    public static Key generate(String curveName) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curveName));
            return new Key(generator.generateKeyPair());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static final class Key {
        private final KeyPair pair;

        private Key(KeyPair pair) {
            this.pair = pair;
        }

        /** Public key dạng SPKI DER, như app gửi lên. */
        public byte[] spki() {
            return pair.getPublic().getEncoded();
        }

        /** SPKI base64url không padding. */
        public String spkiB64() {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(spki());
        }

        /** Ký SHA256withECDSA, chữ ký DER (giống iOS X962 và Android). */
        public byte[] sign(byte[] message) {
            try {
                PrivateKey privateKey = pair.getPrivate();
                Signature signature = Signature.getInstance("SHA256withECDSA");
                signature.initSign(privateKey);
                signature.update(message);
                return signature.sign();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
