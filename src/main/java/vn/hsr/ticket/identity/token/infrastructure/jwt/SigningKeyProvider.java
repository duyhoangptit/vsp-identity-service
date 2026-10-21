package vn.hsr.ticket.identity.token.infrastructure.jwt;

import com.nimbusds.jose.jwk.ECKey;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;
import java.util.List;

/** Nguồn khoá ký. Môi trường thật nạp từ Vault theo bảng signing_key với vòng đời PENDING/ACTIVE/VERIFY_ONLY (TODO). */
public interface SigningKeyProvider extends VerificationKeysApi {

    /** Khoá đang dùng để ký (có private) của realm; mỗi realm có khoá riêng (CLAUDE.md quyết định 3). */
    ECKey activeKey(String tenantCode);

}
