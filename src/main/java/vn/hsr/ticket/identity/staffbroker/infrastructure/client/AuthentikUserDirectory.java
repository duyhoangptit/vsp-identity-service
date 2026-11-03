package vn.hsr.ticket.identity.staffbroker.infrastructure.client;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;
import vn.hsr.ticket.identity.staffbroker.domain.IdpUserDirectoryPort;

/**
 * Đọc người dùng authentik qua {@code GET /api/v3/core/users/} (API token, chỉ cần quyền xem người dùng), từng trang
 * {@value #PAGE_SIZE} người. {@code subjectField} là trường của người dùng trùng với claim {@code sub} mà provider
 * OIDC đặt, theo "Subject mode" của provider: {@code uid} (Based on the Hashed User ID, mặc định), {@code uuid},
 * {@code username}, {@code email}, hoặc đường dẫn thuộc tính như {@code attributes.upn}. Sai trường thì không subject
 * nào khớp, ngưỡng an toàn của {@code StaffReconcileService} chặn việc vô hiệu hàng loạt.
 */
public class AuthentikUserDirectory implements IdpUserDirectoryPort {

    private static final Logger LOG = LoggerFactory.getLogger(AuthentikUserDirectory.class);
    static final int PAGE_SIZE = 200;
    /** Trần số trang (200 nghìn người dùng) phòng phản hồi phân trang lỗi lặp vô hạn. */
    private static final int MAX_PAGES = 1000;

    private final RestClient client;
    private final JsonMapper json;
    private final String apiUrl;
    private final String apiToken;
    private final String[] subjectPath;

    /**
     * @param apiUrl gốc API authentik, ví dụ {@code https://sso.example.vn}; để trống thì lấy scheme + host của
     *               {@code idp_config.issuer_url}
     */
    public AuthentikUserDirectory(RestClient client, JsonMapper json, String apiUrl, String apiToken,
                                  String subjectField) {
        if (apiToken == null || apiToken.isBlank()) {
            throw new IllegalStateException("Thiếu identity.sso.reconcile.api-token cho job đối chiếu nhân viên");
        }
        this.client = client;
        this.json = json;
        this.apiUrl = apiUrl;
        this.apiToken = apiToken;
        this.subjectPath = subjectField.split("\\.");
    }

    @Override
    public List<IdpUser> listUsers(String issuerUrl) {
        String base = base(issuerUrl);
        List<IdpUser> users = new ArrayList<>();
        try {
            int page = 1;
            for (int i = 0; i < MAX_PAGES && page > 0; i++) {
                String body = client.get()
                        .uri(base + "/api/v3/core/users/?page={page}&page_size={size}&include_groups=false",
                                page, PAGE_SIZE)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + apiToken)
                        .accept(MediaType.APPLICATION_JSON).retrieve().body(String.class);
                JsonNode root = json.readTree(body == null ? "" : body);
                JsonNode results = root.path("results");
                if (!results.isArray()) {
                    throw new IllegalStateException("phản hồi thiếu results");
                }
                for (JsonNode user : results) {
                    String subject = subject(user);
                    if (subject != null) {
                        users.add(new IdpUser(subject, user.path("is_active").asBoolean(false)));
                    }
                }
                page = root.path("pagination").path("next").asInt(0);
            }
            if (page > 0) {
                throw new IllegalStateException("quá " + MAX_PAGES + " trang");
            }
        } catch (RuntimeException e) {
            LOG.warn("Không đọc được danh sách người dùng authentik: {}", e.getClass().getSimpleName());
            throw new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE, "Không đọc được danh sách người dùng IdP");
        }
        return users;
    }

    private String subject(JsonNode user) {
        JsonNode node = user;
        for (String key : subjectPath) {
            node = node.path(key);
        }
        if (node.isMissingNode() || node.isNull()) {
            return null;
        }
        String value = node.asString();
        return value.isBlank() ? null : value;
    }

    private String base(String issuerUrl) {
        if (apiUrl != null && !apiUrl.isBlank()) {
            return apiUrl.replaceAll("/+$", "");
        }
        URI issuer = URI.create(issuerUrl);
        return issuer.getScheme() + "://" + issuer.getRawAuthority();
    }
}
