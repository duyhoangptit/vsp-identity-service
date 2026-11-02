package vn.hsr.ticket.identity.token.infrastructure.vault;

import java.util.Base64;
import java.util.Map;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.token.domain.KeyVaultPort;

/**
 * Khoá ký ở Vault Transit (CLAUDE.md mục 5.4): mỗi realm một khoá {@code ecdsa-p256} tên {@code <prefix><tenant>},
 * mỗi lần xoay là một phiên bản mới của khoá đó. {@code kid = <tên khoá>-v<phiên bản>},
 * {@code privateKeyRef = vault-transit:<tên khoá>:<phiên bản>}. Ký bằng {@code transit/sign} với
 * {@code marshaling_algorithm=jws} (chữ ký R||S base64url, đúng định dạng JWS) và chỉ định phiên bản, nên khoá cũ vẫn
 * ký được trong lúc các pod chưa làm mới. Lỗi gọi Vault trả DEPENDENCY_UNAVAILABLE (503); 403 thì đăng nhập lại một lần.
 */
public class VaultTransitClient implements KeyVaultPort {

    static final String REF_PREFIX = "vault-transit:";
    private static final Logger LOG = LoggerFactory.getLogger(VaultTransitClient.class);
    private static final ParameterizedTypeReference<Map<String, Object>> JSON_MAP = new ParameterizedTypeReference<>() {
    };

    private final RestClient http;
    private final VaultTokenSource tokens;
    private final String mount;
    private final String keyPrefix;

    public VaultTransitClient(RestClient http, VaultTokenSource tokens, String mount, String keyPrefix) {
        this.http = http;
        this.tokens = tokens;
        this.mount = mount;
        this.keyPrefix = keyPrefix;
    }

    @Override
    public NewKeyVersion createVersion(String tenantCode) {
        String name = keyPrefix + tenantCode;
        return call("tạo phiên bản khoá " + name, () -> {
            if (readKey(name) == null) {
                send(token -> http.post().uri("/v1/{mount}/keys/{name}", mount, name).header("X-Vault-Token", token)
                        .contentType(MediaType.APPLICATION_JSON).body(Map.of("type", "ecdsa-p256"))
                        .retrieve().toBodilessEntity());
            } else {
                send(token -> http.post().uri("/v1/{mount}/keys/{name}/rotate", mount, name)
                        .header("X-Vault-Token", token).retrieve().toBodilessEntity());
            }
            Map<String, Object> data = readKey(name);
            int version = ((Number) data.get("latest_version")).intValue();
            String pem = (String) ((Map<?, ?>) ((Map<?, ?>) data.get("keys")).get(String.valueOf(version)))
                    .get("public_key");
            return new NewKeyVersion(name + "-v" + version, pem, REF_PREFIX + name + ":" + version);
        });
    }

    /** Ký {@code signingInput} (header.payload của JWS) bằng phiên bản khoá trong {@code privateKeyRef}. */
    public byte[] sign(String privateKeyRef, byte[] signingInput) {
        String[] parts = parseRef(privateKeyRef);
        String name = parts[0];
        int version = Integer.parseInt(parts[1]);
        return call("ký bằng " + name + " v" + version, () -> {
            Map<String, Object> body = send(token -> http.post().uri("/v1/{mount}/sign/{name}", mount, name)
                    .header("X-Vault-Token", token).contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of("input", Base64.getEncoder().encodeToString(signingInput),
                            "key_version", version,
                            "hash_algorithm", "sha2-256",
                            "marshaling_algorithm", "jws"))
                    .retrieve().body(JSON_MAP));
            String signature = (String) ((Map<?, ?>) body.get("data")).get("signature");
            // Dạng vault:v<N>:<chữ ký base64url>
            return Base64.getUrlDecoder().decode(signature.substring(signature.lastIndexOf(':') + 1));
        });
    }

    static String[] parseRef(String privateKeyRef) {
        if (privateKeyRef == null || !privateKeyRef.startsWith(REF_PREFIX)) {
            throw new IllegalArgumentException("private_key_ref không phải Vault Transit");
        }
        String[] parts = privateKeyRef.substring(REF_PREFIX.length()).split(":");
        if (parts.length != 2) {
            throw new IllegalArgumentException("private_key_ref sai định dạng");
        }
        return parts;
    }

    /** @return {@code data} của khoá, null nếu chưa có */
    private Map<String, Object> readKey(String name) {
        try {
            Map<String, Object> body = send(token -> http.get().uri("/v1/{mount}/keys/{name}", mount, name)
                    .header("X-Vault-Token", token).retrieve().body(JSON_MAP));
            @SuppressWarnings("unchecked")
            Map<String, Object> data = (Map<String, Object>) body.get("data");
            return data;
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().value() == HttpStatus.NOT_FOUND.value()) {
                return null;
            }
            throw e;
        }
    }

    /** Gọi kèm token; 403 (token hết hạn hoặc bị thu hồi) thì bỏ token, đăng nhập lại và thử một lần nữa. */
    private <T> T send(Function<String, T> request) {
        try {
            return request.apply(tokens.token());
        } catch (RestClientResponseException e) {
            if (e.getStatusCode().value() != HttpStatus.FORBIDDEN.value()) {
                throw e;
            }
            tokens.invalidate();
            return request.apply(tokens.token());
        }
    }

    private <T> T call(String action, java.util.function.Supplier<T> work) {
        try {
            return work.get();
        } catch (RestClientResponseException e) {
            LOG.error("Vault từ chối {}: HTTP {}", action, e.getStatusCode().value());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        } catch (RestClientException | IllegalStateException | ClassCastException | NullPointerException e) {
            LOG.error("Không {} được ở Vault: {}", action, e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE);
        }
    }
}
