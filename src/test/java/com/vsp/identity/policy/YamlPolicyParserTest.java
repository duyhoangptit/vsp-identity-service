package com.vsp.identity.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import com.vsp.identity.policy.api.TenantPolicy;
import com.vsp.identity.policy.domain.PolicyFormatException;
import com.vsp.identity.policy.infrastructure.yaml.YamlPolicyParser;

class YamlPolicyParserTest {

    private static final Path SEED = Path.of(
            "src/main/resources/db/migration/identity/V202611021000__identity_seed_tenant_policy.sql");

    private final YamlPolicyParser parser = new YamlPolicyParser();

    /** YAML thứ {@code index} (0 = khách, 1 = nhân viên) trong migration seed. */
    private static String seedYaml(int index) throws IOException {
        Matcher m = Pattern.compile("\\$policy\\$(.*?)\\$policy\\$", Pattern.DOTALL).matcher(Files.readString(SEED));
        for (int i = 0; i <= index; i++) {
            assertThat(m.find()).isTrue();
        }
        return m.group(1);
    }

    @Test
    void policy_seed_doc_duoc_va_trung_gia_tri_mac_dinh() throws IOException {
        TenantPolicy customer = parser.parse(seedYaml(0), 1, TenantPolicy.defaults("CUSTOMER"));
        TenantPolicy staff = parser.parse(seedYaml(1), 1, TenantPolicy.defaults("STAFF"));

        TenantPolicy customerDefaults = TenantPolicy.defaults("CUSTOMER");
        assertThat(customer.session()).isEqualTo(customerDefaults.session());
        assertThat(customer.mfa().triggers()).containsExactlyInAnyOrder("NEW_DEVICE", "GEO_VELOCITY",
                "SENSITIVE_ACTION");
        assertThat(customer.partnerScopesOf("MOMO")).containsExactly("booking:self");
        assertThat(customer.partnerScopesOf("GPBANK")).containsExactly("booking:self");

        TenantPolicy staffDefaults = TenantPolicy.defaults("STAFF");
        assertThat(staff.version()).isEqualTo(1);
        assertThat(staff.session()).isEqualTo(staffDefaults.session());
        assertThat(staff.stepUp()).isEqualTo(staffDefaults.stepUp());
        assertThat(staff.roles()).isEqualTo(staffDefaults.roles());
        assertThat(staff.sso()).isEqualTo(staffDefaults.sso());
    }

    @Test
    void truong_thieu_lay_tu_mac_dinh() {
        TenantPolicy policy = parser.parse("session:\n  maxActivePerUser: 2\n", 3, TenantPolicy.defaults("STAFF"));

        assertThat(policy.version()).isEqualTo(3);
        assertThat(policy.session().maxActivePerUser()).isEqualTo(2);
        assertThat(policy.session().idleTtl()).isEqualTo(Duration.ofMinutes(30));
        assertThat(policy.session().absoluteTtl()).isEqualTo(Duration.ofHours(8));
        assertThat(policy.sso().requireAmr()).isEqualTo(List.of("mfa"));
    }

    @Test
    void four_eyes_mac_dinh_true() {
        assertThat(parser.parse("roles:\n  mfaSetupDeadline: 7d\n", 1, TenantPolicy.defaults("STAFF")).roles()
                .fourEyesApproval()).isTrue();
        assertThat(TenantPolicy.defaults("STAFF").roles().fourEyesApproval()).isTrue();
    }

    @Test
    void four_eyes_false_doc_duoc() {
        assertThat(parser.parse("roles:\n  fourEyesApproval: false\n", 1, TenantPolicy.defaults("STAFF")).roles()
                .fourEyesApproval()).isFalse();
    }

    @Test
    void four_eyes_sai_kieu_bao_loi() {
        assertThatThrownBy(() -> parser.parse("roles:\n  fourEyesApproval: \"x\"\n", 1, TenantPolicy.defaults("STAFF")))
                .isInstanceOf(com.vsp.identity.policy.domain.PolicyFormatException.class);
    }

    @Test
    void yaml_rong_la_bo_mac_dinh() {
        TenantPolicy base = TenantPolicy.defaults("CUSTOMER");

        TenantPolicy policy = parser.parse("", 2, base);

        assertThat(policy.session()).isEqualTo(base.session());
        assertThat(policy.mfa()).isEqualTo(base.mfa());
    }

    @Test
    void thoi_luong_doc_theo_don_vi() {
        TenantPolicy policy = parser.parse("stepUp:\n  maxAge: 90s\nroles:\n  mfaSetupDeadline: 3d\n", 1,
                TenantPolicy.defaults("STAFF"));

        assertThat(policy.stepUp().maxAge()).isEqualTo(Duration.ofSeconds(90));
        assertThat(policy.roles().mfaSetupDeadline()).isEqualTo(Duration.ofDays(3));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "session: [1, 2]",
            "session:\n  maxActivePerUser: 0",
            "session:\n  maxActivePerUser: '3'",
            "session:\n  idleTtl: 30",
            "session:\n  idleTtl: 0m",
            "stepUp:\n  maxAge: 10 phut",
            "mfa:\n  triggers: [NEW_DEVIC]",
            "sso:\n  requireAmr: []",
            "sso:\n  jitProvision: 'yes'",
            "partnerChannels:\n  MOMO: { scopes: [] }",
            "partnerChannels:\n  momo: { scopes: [booking:self] }",
            "partnerChannels:\n  MOMO: { scopes: ['BOOKING SELF'] }",
            "session:\n  maxActivePerUser: [",
            "- a\n- b",
    })
    void policy_sai_bi_tu_choi(String yaml) {
        assertThatThrownBy(() -> parser.parse(yaml, 1, TenantPolicy.defaults("STAFF")))
                .isInstanceOf(PolicyFormatException.class);
    }

    @Test
    void khong_tao_doi_tuong_tuy_y_tu_yaml() {
        assertThatThrownBy(() -> parser.parse("x: !!java.io.File [/tmp]", 1, TenantPolicy.defaults("STAFF")))
                .isInstanceOf(PolicyFormatException.class);
    }

    @Test
    void doc_password_enabled_true() {
        TenantPolicy policy = parser.parse("password:\n  enabled: true\n", 2, TenantPolicy.defaults("STAFF"));

        assertThat(policy.password().enabled()).isTrue();
    }

    @Test
    void thieu_khoi_password_thi_tat() {
        TenantPolicy policy = parser.parse("sso:\n  jitProvision: true\n", 2, TenantPolicy.defaults("STAFF"));

        assertThat(policy.password().enabled()).isFalse();
    }

    @Test
    void khoi_password_cua_realm_khach_bo_qua_khoa_khac() {
        TenantPolicy policy = parser.parse("password:\n  minLength: 10\n  algorithm: ARGON2ID\n", 2,
                TenantPolicy.defaults("CUSTOMER"));

        assertThat(policy.password().enabled()).isFalse();
    }

    @Test
    void password_enabled_sai_kieu_bao_loi() {
        assertThatThrownBy(() -> parser.parse("password:\n  enabled: \"co\"\n", 2, TenantPolicy.defaults("STAFF")))
                .isInstanceOf(PolicyFormatException.class).hasMessageContaining("password.enabled");
    }
}
