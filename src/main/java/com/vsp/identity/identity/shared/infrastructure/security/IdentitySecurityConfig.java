package com.vsp.identity.shared.infrastructure.security;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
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
import com.vsp.identity.policy.api.TenantApi;
import com.vsp.identity.policy.api.PolicyApi;
import com.vsp.identity.rbac.api.RbacApi;
import com.vsp.identity.session.api.SessionApi;
import com.vsp.identity.token.api.VerificationKeysApi;

/**
 * Resource server cho các endpoint cần biết người gọi (/me/*, /logout, backoffice sau này). Mặc định mọi đường dẫn
 * đều phải đăng nhập; chỉ các đường dẫn công khai dưới đây được mở. {@code /internal/**} chỉ nhận chứng chỉ client
 * (mTLS): mỗi endpoint mở cho các CN khai trong {@code identity.internal.<endpoint>-callers} (mặc định rỗng là chưa ai
 * gọi được, trừ contacts cho customer-service), đường dẫn nội bộ khác đóng hẳn. Yêu cầu TLS bật {@code client-auth} ở môi
 * trường thật.
 */
@Configuration
@EnableWebSecurity
public class IdentitySecurityConfig {

    @Bean
    ProblemSecurityHandlers problemSecurityHandlers(JsonMapper json) {
        return new ProblemSecurityHandlers(json);
    }

    @Bean
    TenantJwtDecoders tenantJwtDecoders(TenantApi tenants, VerificationKeysApi keys, SessionApi sessions) {
        return new TenantJwtDecoders(tenants, keys, sessions);
    }

    @Bean
    AuthenticationManagerResolver<HttpServletRequest> tenantJwtResolver(TenantJwtDecoders decoders) {
        return new TenantJwtAuthenticationManagerResolver(decoders);
    }

    /** Danh tính service từ CN của chứng chỉ client; chỉ các CN khai trong cấu hình mới có quyền. */
    @Bean
    UserDetailsService serviceDirectory(
            @Value("${identity.internal.contacts-callers:customer}") List<String> contactsCallers,
            @Value("${identity.internal.session-revoke-callers:}") List<String> sessionRevokeCallers,
            @Value("${identity.internal.introspect-callers:}") List<String> introspectCallers,
            @Value("${identity.internal.authz-context-callers:}") List<String> authzContextCallers,
            @Value("${identity.internal.customer-admin-callers:}") List<String> customerAdminCallers) {
        return new ServiceIdentity(Map.of(
                ServiceIdentity.CONTACTS_READ, contactsCallers,
                ServiceIdentity.SESSIONS_REVOKE, sessionRevokeCallers,
                ServiceIdentity.TOKENS_INTROSPECT, introspectCallers,
                ServiceIdentity.AUTHZ_READ, authzContextCallers,
                ServiceIdentity.CUSTOMERS_ADMIN, customerAdminCallers));
    }

    @Bean
    public AdminPermissionGuard adminPermissionGuard(RbacApi rbac, PolicyApi policies,
                                                     com.vsp.identity.account.api.AccountApi accounts,
                                                     com.vsp.identity.policy.api.TenantApi tenants,
                                                     @Value("${identity.staff-tenant:ticket-staff}") String staffTenant,
                                                     ObjectProvider<Clock> clock) {
        return new AdminPermissionGuard(rbac, policies, accounts, tenants, staffTenant,
                clock.getIfAvailable(Clock::systemUTC));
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
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/social/nonce", "/api/v1/auth/social/*/exchange",
                                "/api/v1/auth/social/complete").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/auth/partner-oidc/*/authorize").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/partner-oidc/*/callback",
                                "/api/v1/auth/partner-oidc/*/register").permitAll()
                        // Khoá thiết bị: chỉ xin challenge và đăng nhập là ẩn danh; /register* cần token.
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/device-key/challenge",
                                "/api/v1/auth/device-key/login").permitAll()
                        .requestMatchers("/t/*/.well-known/jwks.json").permitAll()
                        .requestMatchers("/backoffice/v1/auth/sso/**").permitAll()
                        .requestMatchers(HttpMethod.POST, "/backoffice/v1/auth/login").permitAll()
                        // TODO: chuyển actuator sang cổng quản trị riêng; prometheus hiện mở như trước khi có security.
                        .requestMatchers("/actuator/health/**", "/actuator/info", "/actuator/prometheus").permitAll()
                        .requestMatchers("/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html").permitAll()
                        .requestMatchers(HttpMethod.GET, "/internal/v1/users/*/contacts")
                        .hasAuthority(ServiceIdentity.CONTACTS_READ)
                        .requestMatchers(HttpMethod.POST, "/internal/v1/sessions/*/revoke")
                        .hasAuthority(ServiceIdentity.SESSIONS_REVOKE)
                        .requestMatchers(HttpMethod.POST, "/internal/v1/tokens/introspect")
                        .hasAuthority(ServiceIdentity.TOKENS_INTROSPECT)
                        .requestMatchers(HttpMethod.GET, "/internal/v1/users/*/authz-context")
                        .hasAuthority(ServiceIdentity.AUTHZ_READ)
                        .requestMatchers(HttpMethod.GET, "/internal/v1/customers/*")
                        .hasAuthority(ServiceIdentity.CUSTOMERS_ADMIN)
                        .requestMatchers(HttpMethod.POST, "/internal/v1/customers/lookup", "/internal/v1/customers/status",
                                "/internal/v1/customers/*/disable", "/internal/v1/customers/*/enable")
                        .hasAuthority(ServiceIdentity.CUSTOMERS_ADMIN)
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
