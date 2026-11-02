package vn.hsr.ticket.identity.token.domain;

/**
 * Nơi giữ khoá riêng (Vault Transit): tạo phiên bản khoá mới cho realm, trả khoá công khai. Khoá riêng không bao giờ
 * rời nơi giữ; ký bằng tham chiếu {@code privateKeyRef}.
 */
public interface KeyVaultPort {

    /**
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException DEPENDENCY_UNAVAILABLE khi không gọi được nơi giữ khoá
     */
    NewKeyVersion createVersion(String tenantCode);

    /** @param publicKeyPem khoá công khai EC P-256 dạng PEM (SPKI) */
    record NewKeyVersion(String kid, String publicKeyPem, String privateKeyRef) {
    }
}
