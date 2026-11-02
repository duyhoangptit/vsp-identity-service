package vn.hsr.ticket.identity.token.infrastructure.vault;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;

/**
 * Token gọi Vault. {@link #fixed} cho dev (biến môi trường); {@link #kubernetes} đăng nhập bằng service account token
 * của pod, đăng nhập lại khi dùng hết 80% thời hạn lease hoặc khi Vault trả 403. Không ghi log token.
 */
public interface VaultTokenSource {

    String token();

    /** Bỏ token hiện tại (Vault trả 403); lần gọi {@link #token()} sau đăng nhập lại nếu được. */
    void invalidate();

    static VaultTokenSource fixed(String token) {
        if (token == null || token.isBlank()) {
            throw new IllegalStateException("Thiếu identity.vault.token");
        }
        return new VaultTokenSource() {
            @Override
            public String token() {
                return token;
            }

            @Override
            public void invalidate() {
            }
        };
    }

    static VaultTokenSource kubernetes(RestClient http, String authMount, String role, Path serviceAccountToken,
                                       Clock clock) {
        return new KubernetesLogin(http, authMount, role, serviceAccountToken, clock);
    }

    final class KubernetesLogin implements VaultTokenSource {

        private static final ParameterizedTypeReference<Map<String, Object>> JSON_MAP = new ParameterizedTypeReference<>() {
        };

        private final RestClient http;
        private final String authMount;
        private final String role;
        private final Path serviceAccountToken;
        private final Clock clock;
        private String token;
        private Instant renewAt = Instant.MIN;

        KubernetesLogin(RestClient http, String authMount, String role, Path serviceAccountToken, Clock clock) {
            this.http = http;
            this.authMount = authMount;
            this.role = role;
            this.serviceAccountToken = serviceAccountToken;
            this.clock = clock;
        }

        @Override
        public synchronized String token() {
            if (token == null || !clock.instant().isBefore(renewAt)) {
                login();
            }
            return token;
        }

        @Override
        public synchronized void invalidate() {
            token = null;
        }

        @SuppressWarnings("unchecked")
        private void login() {
            String jwt;
            try {
                jwt = Files.readString(serviceAccountToken).trim();
            } catch (java.io.IOException e) {
                throw new IllegalStateException("Không đọc được service account token của pod", e);
            }
            Map<String, Object> body = http.post().uri("/v1/auth/{mount}/login", authMount)
                    .contentType(MediaType.APPLICATION_JSON).body(Map.of("role", role, "jwt", jwt))
                    .retrieve().body(JSON_MAP);
            Map<String, Object> auth = (Map<String, Object>) body.get("auth");
            long lease = ((Number) auth.get("lease_duration")).longValue();
            token = (String) auth.get("client_token");
            renewAt = clock.instant().plus(Duration.ofSeconds(lease * 8 / 10));
        }
    }
}
