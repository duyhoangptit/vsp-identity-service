package vn.hsr.ticket.identity.token.infrastructure.jwt;

import com.nimbusds.jose.JWSSigner;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;

/**
 * Nguồn khoá ký. Môi trường thật: {@link DatabaseSigningKeyProvider} (bảng {@code signing_key}, ký bằng Vault Transit);
 * local và test: {@link LocalSigningKeyProvider}.
 */
public interface SigningKeyProvider extends VerificationKeysApi {

    /**
     * Khoá đang ký của realm; mỗi realm có khoá riêng (CLAUDE.md quyết định 3). Khoá riêng có thể nằm ngoài tiến trình,
     * nên chỉ trả bộ ký.
     *
     * @throws vn.hsr.ticket.identity.shared.kernel.DomainException DEPENDENCY_UNAVAILABLE khi realm chưa có khoá ACTIVE
     */
    ActiveKey signingKey(String tenantCode);

    record ActiveKey(String kid, JWSSigner signer) {
    }
}
