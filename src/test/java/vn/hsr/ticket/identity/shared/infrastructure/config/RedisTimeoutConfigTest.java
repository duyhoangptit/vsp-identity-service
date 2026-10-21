package vn.hsr.ticket.identity.shared.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.core.io.ClassPathResource;

/** Redis treo không được giữ kết nối DB lâu: lệnh và kết nối phải có timeout ngắn (login ghi Redis trong transaction). */
class RedisTimeoutConfigTest {

    @Test
    void redis_co_timeout_lenh_va_ket_noi_duoi_hai_giay() {
        var yaml = new YamlPropertiesFactoryBean();
        yaml.setResources(new ClassPathResource("application.yml"));
        var props = yaml.getObject();
        assertThat(props.getProperty("spring.data.redis.timeout")).isEqualTo("1s");
        assertThat(props.getProperty("spring.data.redis.connect-timeout")).isEqualTo("1s");
    }
}
