package vn.hsr.ticket.identity.shared.kernel;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Lỗi nghiệp vụ. Tầng web chuyển thành problem+json theo {@link IdentityError}. */
public class DomainException extends RuntimeException {

    private final IdentityError error;
    private final Long retryAfterSeconds;
    private final Map<String, Object> extensions = new LinkedHashMap<>();

    public DomainException(IdentityError error) {
        this(error, error.defaultMessage(), null);
    }

    public DomainException(IdentityError error, String message) {
        this(error, message, null);
    }

    public DomainException(IdentityError error, String message, Long retryAfterSeconds) {
        super(message);
        this.error = Objects.requireNonNull(error);
        this.retryAfterSeconds = retryAfterSeconds;
    }

    /** Thêm thuộc tính vào thân problem+json (ví dụ {@code registrationTicket}). Không đưa dữ liệu nhạy cảm vào đây. */
    public DomainException with(String name, Object value) {
        extensions.put(name, value);
        return this;
    }

    public Map<String, Object> extensions() {
        return Collections.unmodifiableMap(extensions);
    }

    public IdentityError error() {
        return error;
    }

    /** Có giá trị khi lỗi kèm header Retry-After (rate limit, khoá tạm). */
    public Long retryAfterSeconds() {
        return retryAfterSeconds;
    }
}
