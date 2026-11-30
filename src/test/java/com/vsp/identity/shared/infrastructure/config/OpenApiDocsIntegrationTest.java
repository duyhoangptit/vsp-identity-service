package com.vsp.identity.shared.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Tài liệu OpenAPI của API quản trị cho Platform Console ({@code @vsp/api-identity} sinh kiểu từ đây). Chỉ
 * {@code /api/v1/admin/**}; ghi ra {@code target/openapi/identity-admin.json} để frontend chép mà không cần chạy service.
 * springdoc vẫn tắt mặc định ở môi trường chạy thật.
 */
@SpringBootTest(properties = {"springdoc.api-docs.enabled=true", "springdoc.paths-to-match=/api/v1/admin/**"})
@AutoConfigureMockMvc
@Testcontainers
class OpenApiDocsIntegrationTest {

    @Container
    static final PostgreSQLContainer PG = new PostgreSQLContainer("postgres:16-alpine")
            .withDatabaseName("identity").withUsername("identity").withPassword("identity");

    @Container
    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", PG::getJdbcUrl);
        r.add("spring.datasource.username", PG::getUsername);
        r.add("spring.datasource.password", PG::getPassword);
        r.add("spring.data.redis.host", REDIS::getHost);
        r.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
        r.add("spring.kafka.listener.auto-startup", () -> "false");
        r.add("identity.pii.encryption-key-base64", OpenApiDocsIntegrationTest::randomKey);
        r.add("identity.pii.blind-index-key-base64", OpenApiDocsIntegrationTest::randomKey);
    }

    private static String randomKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }

    @Autowired
    MockMvc mockMvc;

    @Test
    void tai_lieu_openapi_co_api_quan_tri_nhan_vien() throws Exception {
        String body = mockMvc.perform(get("/v3/api-docs")).andExpect(status().isOk()).andReturn().getResponse()
                .getContentAsString(StandardCharsets.UTF_8);

        JsonNode doc = JsonMapper.builder().build().readTree(body);
        JsonNode paths = doc.get("paths");
        for (String p : List.of("/api/v1/admin/users", "/api/v1/admin/users/{id}", "/api/v1/admin/users/{id}/roles",
                "/api/v1/admin/users/{id}/roles/{roleCode}", "/api/v1/admin/role-matrix",
                "/api/v1/admin/applications")) {
            assertThat(paths.has(p)).as(p).isTrue();
        }
        assertThat(paths.propertyNames()).noneMatch(p -> p.startsWith("/internal"));
        JsonNode schemas = doc.get("components").get("schemas");
        assertThat(schemas.get("DisableBody").get("properties").has("reasonCode")).isTrue();
        assertThat(schemas.get("DisableBody").get("properties").has("note")).isTrue();
        assertThat(schemas.get("StaffDetail").get("properties").has("disabledNote")).isTrue();

        Path out = Path.of("target", "openapi", "identity-admin.json");
        Files.createDirectories(out.getParent());
        Files.writeString(out, doc.toPrettyString());
    }
}
