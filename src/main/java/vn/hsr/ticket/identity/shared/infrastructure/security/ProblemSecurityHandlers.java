package vn.hsr.ticket.identity.shared.infrastructure.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import tools.jackson.databind.json.JsonMapper;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/**
 * Trả lỗi bảo mật dạng problem+json với mã IDN-xxxx (giống {@code ProblemExceptionHandler}, vì các lỗi này phát sinh
 * trước DispatcherServlet nên ControllerAdvice không bắt được). Không lộ chi tiết lỗi xác thực.
 */
public class ProblemSecurityHandlers implements AuthenticationEntryPoint, AccessDeniedHandler {

    private static final Logger LOG = LoggerFactory.getLogger(ProblemSecurityHandlers.class);

    private final JsonMapper json;

    public ProblemSecurityHandlers(JsonMapper json) {
        this.json = json;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException e)
            throws IOException {
        if (e instanceof DependencyUnavailableAuthenticationException) {
            LOG.warn("Không kiểm tra được thu hồi token: {}", e.getCause() == null ? "?" : e.getCause().getClass().getSimpleName());
            write(request, response, IdentityError.DEPENDENCY_UNAVAILABLE);
        } else if (e.getMessage() != null && e.getMessage().contains(SessionRevocationValidator.REVOKED)) {
            write(request, response, IdentityError.SESSION_REVOKED);
        } else {
            write(request, response, IdentityError.UNAUTHENTICATED);
        }
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException e)
            throws IOException {
        write(request, response, IdentityError.FORBIDDEN);
    }

    private void write(HttpServletRequest request, HttpServletResponse response, IdentityError error)
            throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "urn:hsr:identity:error:" + error.code());
        body.put("title", error.name());
        body.put("status", error.httpStatus());
        body.put("detail", error.defaultMessage());
        body.put("instance", request.getRequestURI());
        body.put("code", error.code());
        response.setStatus(error.httpStatus());
        response.setContentType("application/problem+json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write(json.writeValueAsString(body));
    }
}
