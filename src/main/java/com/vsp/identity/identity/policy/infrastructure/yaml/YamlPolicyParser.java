package com.vsp.identity.policy.infrastructure.yaml;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import com.vsp.identity.policy.api.TenantPolicy;
import com.vsp.identity.policy.domain.PolicyFormatException;
import com.vsp.identity.policy.domain.PolicyParserPort;

/**
 * Đọc YAML policy (CLAUDE.md mục 6) thành {@link TenantPolicy}. Chỉ đọc khối đang dùng, trường thiếu lấy từ
 * {@code base}; khối và trường khác được bỏ qua. Thời lượng dạng {@code <số><ms|s|m|h|d>} ({@code m} là phút).
 * Sai kiểu hoặc ngoài miền thì ném {@link PolicyFormatException} nêu tên trường.
 */
public class YamlPolicyParser implements PolicyParserPort {

    private static final Pattern DURATION = Pattern.compile("(\\d{1,9})(ms|s|m|h|d)");
    private static final Pattern SCOPE = Pattern.compile("[a-z][a-z0-9_.-]*(:[a-z0-9_.*-]+)?");
    private static final Pattern CHANNEL = Pattern.compile("[A-Z][A-Z0-9_]{0,15}");
    private static final int MAX_SESSIONS = 100;

    @Override
    public TenantPolicy parse(String yaml, int version, TenantPolicy base) {
        Map<String, Object> root = load(yaml);
        Map<String, Object> session = section(root, "session");
        Map<String, Object> mfa = section(root, "mfa");
        Map<String, Object> stepUp = section(root, "stepUp");
        Map<String, Object> roles = section(root, "roles");
        Map<String, Object> sso = section(root, "sso");
        Map<String, Object> password = section(root, "password");

        int maxActive = integer(session, "maxActivePerUser", "session.maxActivePerUser",
                base.session().maxActivePerUser());
        if (maxActive < 1 || maxActive > MAX_SESSIONS) {
            throw new PolicyFormatException("session.maxActivePerUser phải từ 1 đến " + MAX_SESSIONS);
        }
        var sessionPolicy = new TenantPolicy.Session(maxActive,
                duration(session, "idleTtl", "session.idleTtl", base.session().idleTtl()),
                duration(session, "absoluteTtl", "session.absoluteTtl", base.session().absoluteTtl()));

        Set<String> triggers = mfa.containsKey("triggers")
                ? new LinkedHashSet<>(strings(mfa.get("triggers"), "mfa.triggers")) : base.mfa().triggers();
        for (String trigger : triggers) {
            if (!TenantPolicy.KNOWN_TRIGGERS.contains(trigger)) {
                throw new PolicyFormatException("mfa.triggers có giá trị không hỗ trợ");
            }
        }

        Duration maxAge = duration(stepUp, "maxAge", "stepUp.maxAge", base.stepUp().maxAge());
        Duration deadline = duration(roles, "mfaSetupDeadline", "roles.mfaSetupDeadline",
                base.roles().mfaSetupDeadline());
        boolean fourEyes = bool(roles, "fourEyesApproval", "roles.fourEyesApproval", base.roles().fourEyesApproval());
        if (maxAge == null || deadline == null) {
            throw new PolicyFormatException("stepUp.maxAge và roles.mfaSetupDeadline không được để trống");
        }

        List<String> requireAmr = sso.containsKey("requireAmr")
                ? strings(sso.get("requireAmr"), "sso.requireAmr") : base.sso().requireAmr();
        if (requireAmr.isEmpty()) {
            // Bỏ trống tức là nhận đăng nhập IdP không qua MFA: không cho tắt bằng policy.
            throw new PolicyFormatException("sso.requireAmr không được rỗng");
        }
        boolean jit = bool(sso, "jitProvision", "sso.jitProvision", base.sso().jitProvision());

        boolean passwordEnabled = bool(password, "enabled", "password.enabled", base.password().enabled());

        Map<String, List<String>> partnerScopes = root.containsKey("partnerChannels")
                ? partnerScopes(map(root.get("partnerChannels"), "partnerChannels")) : base.partnerScopes();

        return new TenantPolicy(version, sessionPolicy, new TenantPolicy.Mfa(triggers), new TenantPolicy.StepUp(maxAge),
                new TenantPolicy.Roles(deadline, fourEyes), new TenantPolicy.Sso(requireAmr, jit),
                new TenantPolicy.Password(passwordEnabled), partnerScopes);
    }

    private static Map<String, Object> load(String yaml) {
        Object doc;
        try {
            doc = new Yaml(new SafeConstructor(new LoaderOptions())).load(yaml);
        } catch (YAMLException e) {
            throw new PolicyFormatException("YAML sai cú pháp", e);
        }
        return doc == null ? Map.of() : map(doc, "(gốc)");
    }

    private static Map<String, List<String>> partnerScopes(Map<String, Object> channels) {
        Map<String, List<String>> result = new LinkedHashMap<>();
        channels.forEach((channel, value) -> {
            if (!CHANNEL.matcher(channel).matches()) {
                throw new PolicyFormatException("partnerChannels có mã kênh không hợp lệ");
            }
            String field = "partnerChannels." + channel + ".scopes";
            List<String> scopes = strings(map(value, "partnerChannels." + channel).get("scopes"), field);
            // Phiên webview đối tác luôn phải hạn chế: không cho danh sách rỗng (rỗng = phiên đầy đủ).
            if (scopes.isEmpty() || !scopes.stream().allMatch(s -> SCOPE.matcher(s).matches())) {
                throw new PolicyFormatException(field + " phải có ít nhất một scope hợp lệ");
            }
            if (String.join(" ", scopes).length() > 255) {
                throw new PolicyFormatException(field + " dài quá 255 ký tự");
            }
            result.put(channel, scopes);
        });
        return result;
    }

    private static Map<String, Object> section(Map<String, Object> root, String key) {
        return root.containsKey(key) ? map(root.get(key), key) : Map.of();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value, String field) {
        if (!(value instanceof Map<?, ?> m) || !m.keySet().stream().allMatch(String.class::isInstance)) {
            throw new PolicyFormatException(field + " phải là object");
        }
        return (Map<String, Object>) m;
    }

    private static List<String> strings(Object value, String field) {
        if (!(value instanceof List<?> list) || !list.stream().allMatch(String.class::isInstance)) {
            throw new PolicyFormatException(field + " phải là danh sách chuỗi");
        }
        List<String> result = new ArrayList<>();
        list.forEach(v -> result.add((String) v));
        return result;
    }

    private static int integer(Map<String, Object> section, String key, String field, int fallback) {
        Object value = section.get(key);
        if (value == null) {
            return fallback;
        }
        if (!(value instanceof Integer i)) {
            throw new PolicyFormatException(field + " phải là số nguyên");
        }
        return i;
    }

    private static boolean bool(Map<String, Object> section, String key, String field, boolean fallback) {
        Object value = section.get(key);
        if (value == null) {
            return fallback;
        }
        if (!(value instanceof Boolean b)) {
            throw new PolicyFormatException(field + " phải là true/false");
        }
        return b;
    }

    private static Duration duration(Map<String, Object> section, String key, String field, Duration fallback) {
        Object value = section.get(key);
        if (value == null) {
            return fallback;
        }
        Matcher m = value instanceof String s ? DURATION.matcher(s) : null;
        if (m == null || !m.matches()) {
            throw new PolicyFormatException(field + " phải có dạng <số><ms|s|m|h|d>");
        }
        long amount = Long.parseLong(m.group(1));
        Duration d = switch (m.group(2)) {
            case "ms" -> Duration.ofMillis(amount);
            case "s" -> Duration.ofSeconds(amount);
            case "m" -> Duration.ofMinutes(amount);
            case "h" -> Duration.ofHours(amount);
            default -> Duration.ofDays(amount);
        };
        if (d.isZero()) {
            throw new PolicyFormatException(field + " phải lớn hơn 0");
        }
        return d;
    }
}
