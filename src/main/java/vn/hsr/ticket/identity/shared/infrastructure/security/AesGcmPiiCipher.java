package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import vn.hsr.ticket.identity.shared.port.PiiCipherPort;

/**
 * Mã hoá PII bằng AES-256-GCM (IV 12 byte đặt đầu bản mã) và blind index bằng HMAC-SHA256 có context.
 * TODO(kms): hiện một khoá phiên bản duy nhất; xoay khoá cần bảng phiên bản khoá từ Vault/KMS.
 */
public class AesGcmPiiCipher implements PiiCipherPort {

    private static final int IV_LENGTH = 12;
    private static final int TAG_BITS = 128;

    private final SecretKeySpec encryptionKey;
    private final SecretKeySpec indexKey;
    private final int keyVersion;
    private final SecureRandom random = new SecureRandom();

    public AesGcmPiiCipher(String encryptionKeyBase64, String blindIndexKeyBase64, int keyVersion) {
        byte[] enc = Base64.getDecoder().decode(encryptionKeyBase64);
        if (enc.length != 32) {
            throw new IllegalArgumentException("identity.pii.encryption-key-base64 phải là 32 byte");
        }
        this.encryptionKey = new SecretKeySpec(enc, "AES");
        this.indexKey = new SecretKeySpec(Base64.getDecoder().decode(blindIndexKeyBase64), "HmacSHA256");
        this.keyVersion = keyVersion;
    }

    @Override
    public byte[] blindIndex(String context, String normalizedValue) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(indexKey);
            return mac.doFinal((context + "|" + normalizedValue).getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public EncryptedValue encrypt(String plaintext) {
        try {
            byte[] iv = new byte[IV_LENGTH];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, new GCMParameterSpec(TAG_BITS, iv));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return new EncryptedValue(ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array(),
                    keyVersion);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String decrypt(byte[] ciphertext, int version) {
        if (version != keyVersion) {
            throw new IllegalStateException("Không có khoá cho phiên bản " + version);
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey, new GCMParameterSpec(TAG_BITS, ciphertext, 0, IV_LENGTH));
            return new String(cipher.doFinal(ciphertext, IV_LENGTH, ciphertext.length - IV_LENGTH),
                    StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
