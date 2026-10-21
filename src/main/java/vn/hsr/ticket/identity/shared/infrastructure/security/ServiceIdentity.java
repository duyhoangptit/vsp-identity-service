package vn.hsr.ticket.identity.shared.infrastructure.security;

import java.util.List;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

/** Ánh xạ CN của chứng chỉ client sang quyền gọi API nội bộ. CN lạ bị từ chối (401). */
public final class ServiceIdentity implements UserDetailsService {

    static final String CONTACTS_READ = "internal:contacts:read";

    private final List<String> contactsCallers;

    ServiceIdentity(List<String> contactsCallers) {
        this.contactsCallers = contactsCallers.stream().map(String::trim).filter(c -> !c.isEmpty()).toList();
    }

    @Override
    public UserDetails loadUserByUsername(String commonName) {
        if (!contactsCallers.contains(commonName)) {
            throw new UsernameNotFoundException("service_not_allowed");
        }
        return User.withUsername(commonName).password("{noop}").authorities(AuthorityUtils.createAuthorityList(CONTACTS_READ))
                .build();
    }
}
