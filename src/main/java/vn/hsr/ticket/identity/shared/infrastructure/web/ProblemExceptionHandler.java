package vn.hsr.ticket.identity.shared.infrastructure.web;

import java.net.URI;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import vn.hsr.ticket.identity.shared.kernel.DomainException;
import vn.hsr.ticket.identity.shared.kernel.IdentityError;

/** Chuyển lỗi sang RFC 9457 problem+json với mã IDN-xxxx (CLAUDE.md mục 8.4). Không lộ stack trace hay PII. */
@RestControllerAdvice
public class ProblemExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(ProblemExceptionHandler.class);

    @ExceptionHandler(DomainException.class)
    public ResponseEntity<ProblemDetail> domain(DomainException e) {
        IdentityError error = e.error();
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.valueOf(error.httpStatus()),
                e.getMessage());
        problem.setType(URI.create("urn:hsr:identity:error:" + error.code()));
        problem.setTitle(error.name());
        problem.setProperty("code", error.code());
        e.extensions().forEach(problem::setProperty);
        var response = ResponseEntity.status(error.httpStatus()).contentType(
                org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON);
        if (e.retryAfterSeconds() != null) {
            problem.setProperty("retryAfterSeconds", e.retryAfterSeconds());
            response.header(HttpHeaders.RETRY_AFTER, String.valueOf(e.retryAfterSeconds()));
        }
        return response.body(problem);
    }

    /** Body không phải JSON, sai kiểu hoặc giá trị enum lạ; path/query sai kiểu (vd id không phải uuid) hoặc thiếu query bắt buộc. */
    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class,
            MissingServletRequestParameterException.class})
    public ResponseEntity<ProblemDetail> unreadable(Exception e) {
        return domain(new DomainException(IdentityError.VALIDATION_FAILED));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ProblemDetail> validation(MethodArgumentNotValidException e) {
        return domain(new DomainException(IdentityError.VALIDATION_FAILED));
    }

    /** Đường dẫn không tồn tại (ví dụ trình duyệt tự gọi /favicon.ico): trả 404, không coi là lỗi hệ thống. */
    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ProblemDetail> notFound(NoResourceFoundException e) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, "Không tìm thấy tài nguyên");
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .contentType(org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON).body(problem);
    }

    /** Redis mất kết nối hoặc quá thời gian: fail-closed với 503 IDN-5031 (CLAUDE.md mục 10.3). */
    @ExceptionHandler({RedisConnectionFailureException.class, RedisSystemException.class, QueryTimeoutException.class})
    public ResponseEntity<ProblemDetail> dependencyUnavailable(Exception e) {
        LOG.warn("Phụ thuộc không sẵn sàng: {} ({})", e.getClass().getSimpleName(),
                NestedExceptionUtils.getMostSpecificCause(e).getClass().getSimpleName());
        return domain(new DomainException(IdentityError.DEPENDENCY_UNAVAILABLE));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> unexpected(Exception e) {
        LOG.error("Lỗi không lường trước", e);
        return domain(new DomainException(IdentityError.INTERNAL_ERROR));
    }
}
