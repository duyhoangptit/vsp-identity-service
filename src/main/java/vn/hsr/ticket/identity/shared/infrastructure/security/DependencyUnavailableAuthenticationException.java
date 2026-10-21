package vn.hsr.ticket.identity.shared.infrastructure.security;

import org.springframework.security.core.AuthenticationException;

/**
 * Không kiểm tra được thu hồi token vì phụ thuộc (Redis) lỗi. Cố ý không kế thừa AuthenticationServiceException:
 * bộ xử lý lỗi mặc định của resource server ném lại loại đó ra ngoài filter thay vì gọi entry point, nên sẽ không
 * trả được 503 IDN-5031.
 */
public class DependencyUnavailableAuthenticationException extends AuthenticationException {

    public DependencyUnavailableAuthenticationException(String message, Throwable cause) {
        super(message, cause);
    }
}
