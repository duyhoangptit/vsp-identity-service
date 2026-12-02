package com.vsp.identity.shared.infrastructure.security;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/**
 * Ánh xạ CN của chứng chỉ client sang quyền gọi từng API nội bộ (cấu hình {@code identity.internal.*-callers}).
 * CN không có quyền nào bị từ chối (401); CN có quyền khác bị 403 ở endpoint không thuộc quyền của nó.
 */
public final class ServiceIdentity implements UserDetailsService {

    static final String CONTACTS_READ = "internal:contacts:read";
    static final String SESSIONS_REVOKE = "internal:sessions:revoke";
    static final String TOKENS_INTROSPECT = "internal:tokens:introspect";
    static final String AUTHZ_READ = "internal:authz:read";
    static final String CUSTOMERS_ADMIN = "internal:customers:admin";

    /** Quyền → danh sách CN được phép. */
    private final Map<String, List<String>> callers;

    ServiceIdentity(Map<String, List<String>> callers) {
        this.callers = callers.entrySet().stream().collect(java.util.stream.Collectors.toUnmodifiableMap(
                Map.Entry::getKey,
                e -> e.getValue().stream().map(String::trim).filter(c -> !c.isEmpty()).toList()));
    }

    @Override
    public UserDetails loadUserByUsername(String commonName) {
        Set<String> authorities = new TreeSet<>();
        callers.forEach((authority, names) -> {
            if (names.contains(commonName)) {
                authorities.add(authority);
            }
        });
        if (authorities.isEmpty()) {
            throw new UsernameNotFoundException("service_not_allowed");
        }
        return User.withUsername(commonName).password("{noop}")
                .authorities(AuthorityUtils.createAuthorityList(authorities.toArray(String[]::new))).build();
    }
}
