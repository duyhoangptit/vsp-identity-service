package vn.hsr.ticket.identity.shared.infrastructure.security;

import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;

/** Chọn bộ xác thực JWT theo realm của token; quy tắc hợp lệ nằm ở {@link TenantJwtDecoders}. */
public class TenantJwtAuthenticationManagerResolver implements AuthenticationManagerResolver<HttpServletRequest> {

    private final TenantJwtDecoders decoders;
    private final BearerTokenResolver bearer = new DefaultBearerTokenResolver();
    private final Map<JwtDecoder, AuthenticationManager> managers = new ConcurrentHashMap<>();

    public TenantJwtAuthenticationManagerResolver(TenantJwtDecoders decoders) {
        this.decoders = decoders;
    }

    @Override
    public AuthenticationManager resolve(HttpServletRequest request) {
        try {
            return managers.computeIfAbsent(decoders.decoderFor(bearer.resolve(request)), this::managerFor);
        } catch (RuntimeException e) {
            return reject("Token không hợp lệ");
        }
    }

    private AuthenticationManager managerFor(JwtDecoder decoder) {
        JwtAuthenticationProvider provider = new JwtAuthenticationProvider(decoder);
        // Quyền quản trị kiểm theo DB ở AdminPermissionGuard, không theo claim perms (claim có thể cũ tới 15 phút).
        provider.setJwtAuthenticationConverter(jwt -> new JwtAuthenticationToken(jwt, List.of(), jwt.getSubject()));
        return new ProviderManager(provider);
    }

    private static AuthenticationManager reject(String message) {
        return authentication -> {
            throw new InvalidBearerTokenException(message);
        };
    }
}
