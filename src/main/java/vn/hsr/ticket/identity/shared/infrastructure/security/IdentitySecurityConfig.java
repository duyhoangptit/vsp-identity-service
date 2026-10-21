package vn.hsr.ticket.identity.shared.infrastructure.security;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.policy.api.TenantApi;
import vn.hsr.ticket.identity.rbac.api.RbacApi;
import vn.hsr.ticket.identity.session.api.SessionApi;
import vn.hsr.ticket.identity.token.api.VerificationKeysApi;

/**
 * Resource server cho các endpoint cần biết người gọi (/me/*, /logout, backoffice sau này). Mặc định mọi đường dẫn
 * đều phải đăng nhập; chỉ các đường dẫn công khai dưới đây được mở. {@code /internal/**} đóng hẳn cho tới khi có
 * xác thực dịch vụ. Hiện chỉ mở GET contacts cho chứng chỉ client (mTLS) có CN trong
 * {@code identity.internal.contacts-callers}; yêu cầu TLS bật {@code client-auth} ở môi trường thật.
 */
@Configuration
@EnableWebSecurity
public class IdentitySecurityConfig {

    @Bean
    ProblemSecurityHandlers problemSecurityHandlers(JsonMapper json) {
        return new ProblemSecurityHandlers(json);
    }

    @Bean
    AuthenticationManagerResolver<HttpServletRequest> tenantJwtResolver(TenantApi tenants, VerificationKeysApi keys,
                                                                       SessionApi sessions) {
        return new TenantJwtAuthenticationManagerResolver(tenants, keys, sessions);
    }

    /** Danh tính service từ CN của chứng chỉ client; chỉ các CN khai trong cấu hình mới có quyền. */
    @Bean
    UserDetailsService serviceDirectory(
            @Value("${identity.internal.contacts-callers:passenger}") List<String> contactsCallers) {
        return new ServiceIdentity(contactsCallers);
    }

    @Bean
    public AdminPermissionGuard adminPermissionGuard(RbacApi rbac) {
        return new AdminPermissionGuard(rbac);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http,
                                            AuthenticationManagerResolver<HttpServletRequest> resolver,
                                            ProblemSecurityHandlers problems,
                                            UserDetailsService serviceDirectory) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(DispatcherType.ERROR, DispatcherType.FORWARD).permitAll()
                        .requestMatchers("/api/v1/auth/register", "/api/v1/auth/otp/send",
                                "/api/v1/auth/otp/verify", "/api/v1/auth/login", "/api/v1/auth/mfa/verify", "/api/v1/auth/password/forgot",
                                "/api/v1/auth/password/reset", "/api/v1/auth/refresh").permitAll()
                        .requestMatchers("/t/*/.well-known/jwks.json").permitAll()
                        .requestMatchers("/backoffice/v1/auth/sso/**").permitAll()
                        // TODO: chuyển actuator sang cổng quản trị riêng; prometheus hiện mở như trước khi có security.
                        .requestMatchers("/actuator/health/**", "/actuator/info", "/actuator/prometheus").permitAll()
                        .requestMatchers("/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html").permitAll()
                        .requestMatchers(HttpMethod.GET, "/internal/v1/users/*/contacts")
                        .hasAuthority(ServiceIdentity.CONTACTS_READ)
                        .requestMatchers("/internal/**").denyAll()
                        .anyRequest().authenticated())
                .exceptionHandling(e -> e.authenticationEntryPoint(problems).accessDeniedHandler(problems))
                .oauth2ResourceServer(o -> o.authenticationManagerResolver(resolver)
                        .authenticationEntryPoint(problems).accessDeniedHandler(problems))
                .x509(x -> x.subjectPrincipalRegex("CN=([^,]+)").userDetailsService(serviceDirectory))
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable);
        return http.build();
    }
}
