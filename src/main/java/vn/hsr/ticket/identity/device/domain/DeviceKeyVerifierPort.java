package vn.hsr.ticket.identity.device.domain;

/** Xác minh chữ ký của khoá thiết bị (EC P-256, ECDSA DER). Đầu vào hỏng thì trả {@code false}, không ném lỗi. */
public interface DeviceKeyVerifierPort {

    /** Public key SPKI DER có parse được và đúng EC P-256 không. */
    boolean isSupported(byte[] spkiPublicKey);

    boolean verify(byte[] spkiPublicKey, byte[] message, byte[] derSignature);
}
