package vn.hsr.ticket.identity.shared.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;
import org.springframework.boot.logging.LoggingInitializationContext;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.env.MockEnvironment;

/**
 * logback-spring.xml (chuẩn devops/standards): profile container → JSON logstash có field {@code level} để Alloy gắn
 * label khi đẩy lên Loki; không có container (IDE, test) → text. Không dùng logstash-logback-encoder.
 */
@ExtendWith(OutputCaptureExtension.class)
class LogbackConfigTest {

    private static final String PROBE = "vn.hsr.ticket.identity.Probe";

    private void initWithProfiles(String... profiles) {
        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles(profiles);
        LoggingSystem loggingSystem = LoggingSystem.get(getClass().getClassLoader());
        loggingSystem.cleanUp();
        loggingSystem.beforeInitialize();
        loggingSystem.initialize(new LoggingInitializationContext(env), "classpath:logback-spring.xml", null);
    }

    private static String lineWith(CapturedOutput output, String marker) {
        return output.getOut().lines().filter(l -> l.contains(marker)).findFirst().orElseThrow();
    }

    @AfterEach
    void restore() {
        // trả logging về dạng text cho các test chạy sau trong cùng JVM
        initWithProfiles();
    }

    @Test
    void khong_co_profile_thi_log_dang_text(CapturedOutput output) {
        initWithProfiles();
        LoggerFactory.getLogger(PROBE).info("plain-probe");

        assertThat(lineWith(output, "plain-probe")).doesNotStartWith("{").contains("INFO");
    }

    @Test
    void profile_local_thi_log_dang_text(CapturedOutput output) {
        initWithProfiles("local");
        LoggerFactory.getLogger(PROBE).info("local-probe");

        assertThat(lineWith(output, "local-probe")).doesNotStartWith("{");
    }

    @Test
    void profile_container_thi_log_json_logstash_co_level(CapturedOutput output) {
        initWithProfiles("container");
        LoggerFactory.getLogger(PROBE).info("json-probe");

        assertThat(lineWith(output, "json-probe"))
                .startsWith("{")
                .contains("\"level\":\"INFO\"")
                .contains("\"logger_name\":\"" + PROBE + "\"")
                .contains("\"message\":\"json-probe\"")
                .contains("\"@timestamp\"");
    }

    @Test
    void profile_local_chay_trong_container_thi_log_json(CapturedOutput output) {
        initWithProfiles("local", "container");
        LoggerFactory.getLogger(PROBE).info("container-probe");

        assertThat(lineWith(output, "container-probe")).startsWith("{").contains("\"level\":\"INFO\"");
    }

    @Test
    void thu_vien_on_ao_bi_chan_muc_info(CapturedOutput output) {
        initWithProfiles("container");
        LoggerFactory.getLogger("org.apache.kafka.clients.Probe").info("kafka-info-probe");
        LoggerFactory.getLogger("org.apache.kafka.clients.Probe").warn("kafka-warn-probe");

        assertThat(output.getOut()).doesNotContain("kafka-info-probe").contains("kafka-warn-probe");
    }
}
