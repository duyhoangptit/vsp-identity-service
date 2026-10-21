package vn.hsr.ticket.identity.token.infrastructure.web;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;

/**
 * Công bố khoá công khai của từng realm để resource server xác minh JWT tại chỗ. Gateway cache JWKS 10 phút
 * (CLAUDE.md mục 5.4), nên trả {@code Cache-Control: max-age=600}.
 */
@RestController
public class JwksController {

    static final Duration CACHE = Duration.ofMinutes(10);

    private final VerificationKeysApi keys;
    private final TenantApi tenants;

    public JwksController(VerificationKeysApi keys, TenantApi tenants) {
        this.keys = keys;
        this.tenants = tenants;
    }

    @GetMapping(value = "/t/{tenant}/.well-known/jwks.json", produces = "application/json")
    public ResponseEntity<Map<String, Object>> jwks(@PathVariable("tenant") String tenant) {
        // Tenant lạ ném NOT_FOUND (404) trước khi provider kịp sinh khoá cho tên bất kỳ.
        String code = tenants.requireByCode(tenant).code();
        var body = new JWKSet(new ArrayList<>(keys.publicKeys(code))).toJSONObject();
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(CACHE).cachePublic()).body(body);
    }
}
