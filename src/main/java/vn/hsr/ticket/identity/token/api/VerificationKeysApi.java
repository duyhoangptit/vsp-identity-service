package vn.hsr.ticket.identity.token.api;

import com.nimbusds.jose.jwk.ECKey;
import java.util.List;

/**
 * Khoá công khai của từng realm để xác minh JWT do Identity cấp. Chỉ đọc: không lộ khoá ký (private) ra ngoài module
 * token. Dùng cho JWKS và cho resource server trong chính service này.
 */
public interface VerificationKeysApi {

    /** Giá trị {@code aud} của mọi access token do Identity cấp. */
    String AUDIENCE = "ticket-platform";

    /** Các khoá công khai của realm (gồm khoá đang ký và khoá còn cần để xác minh token cũ). */
    List<ECKey> publicKeys(String tenantCode);
}
