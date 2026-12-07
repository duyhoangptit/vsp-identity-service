package com.vsp.identity.shared.infrastructure.web;

import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Trace id cho mỗi HTTP request (chuẩn VinSpeed, devops/standards/README.md mục "Trace id"):
 *
 * <ul>
 *   <li>lấy id từ header {@value #HEADER} của request nếu hợp lệ (32 hex, định dạng W3C trace-id — service khác
 *       hoặc gateway gọi tới), không thì sinh mới;
 *   <li>đặt vào MDC {@value #MDC_KEY}: mọi dòng log của request mang id này (text {@code [trace=...]}, JSON field
 *       {@code traceId});
 *   <li>trả về trong response header {@value #HEADER} cho mọi kết quả: 2xx, 4xx do Spring Security chặn, 5xx do
 *       exception (cả khi Tomcat chuyển sang trang lỗi {@code /error});
 *   <li>ghi một dòng access log (logger {@code http.access}) cho mỗi request trừ {@code /actuator/**}; 5xx kèm stack
 *       trace. Không log query string (có thể chứa dữ liệu cá nhân).
 * </ul>
 *
 * <p>Thứ tự ngay sau {@code ServerHttpObservationFilter} của Boot và trước Spring Security, nên 401/403 cũng có id.
 * Gọi service khác bằng {@code RestClient}: thêm {@link #propagation()} để id đi theo request.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 2)
public class TraceIdFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Trace-Id";
    public static final String MDC_KEY = "traceId";

    private static final String ATTRIBUTE = TraceIdFilter.class.getName() + ".id";
    private static final Pattern VALID = Pattern.compile("[0-9a-fA-F]{32}");
    private static final Logger access = LoggerFactory.getLogger("http.access");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getDispatcherType() == DispatcherType.ERROR) {
            errorDispatch(request, response, chain);
            return;
        }
        long start = System.nanoTime();
        String traceId = accept(request.getHeader(HEADER));
        request.setAttribute(ATTRIBUTE, traceId);
        response.setHeader(HEADER, traceId);
        MDC.put(MDC_KEY, traceId);
        Throwable failure = null;
        try {
            chain.doFilter(request, response);
        } catch (IOException | ServletException | RuntimeException e) {
            failure = e;
            throw e;
        } finally {
            try {
                if (request.isAsyncStarted()) {
                    request.getAsyncContext().addListener(new AccessOnComplete(request, response, traceId, start));
                } else {
                    logAccess(request, response, failure, start);
                }
            } finally {
                MDC.remove(MDC_KEY);
            }
        }
    }

    /**
     * Lỗi không được xử lý / {@code sendError}: Tomcat dispatch lại request sang {@code /error} (sau khi chain gốc đã
     * kết thúc). Giữ nguyên id của request gốc cho header và log của lần dispatch đó, không ghi access log lần nữa.
     */
    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterNestedErrorDispatch(
            HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        errorDispatch(request, response, chain);
    }

    private static void errorDispatch(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!(request.getAttribute(ATTRIBUTE) instanceof String traceId)) {
            chain.doFilter(request, response);
            return;
        }
        response.setHeader(HEADER, traceId);
        MDC.put(MDC_KEY, traceId);
        try {
            chain.doFilter(request, response);
        } finally {
            MDC.remove(MDC_KEY);
        }
    }

    /** Trace id của request đang xử lý trên thread hiện tại, {@code null} ngoài request. */
    public static String current() {
        return MDC.get(MDC_KEY);
    }

    /** Gắn {@value #HEADER} của request hiện tại vào lời gọi HTTP ra service khác. */
    public static ClientHttpRequestInterceptor propagation() {
        return (outbound, body, execution) -> {
            String traceId = current();
            if (traceId != null && !outbound.getHeaders().containsHeader(HEADER)) {
                outbound.getHeaders().set(HEADER, traceId);
            }
            return execution.execute(outbound, body);
        };
    }

    /** 32 hex chữ thường, định dạng W3C trace-id (cùng dạng id của OpenTelemetry và {@code $request_id} của Nginx). */
    public static String newTraceId() {
        ThreadLocalRandom random = ThreadLocalRandom.current();
        return HexFormat.of().toHexDigits(random.nextLong()) + HexFormat.of().toHexDigits(random.nextLong());
    }

    static String accept(String inbound) {
        return inbound != null && VALID.matcher(inbound).matches() ? inbound.toLowerCase(Locale.ROOT) : newTraceId();
    }

    private static void logAccess(
            HttpServletRequest request, HttpServletResponse response, Throwable failure, long start) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (path.startsWith("/actuator")) {
            return; // health probe / scrape: ồn, không mang lỗi nghiệp vụ
        }
        long ms = (System.nanoTime() - start) / 1_000_000;
        // exception thoát khỏi chain: container trả 500 sau khi filter này kết thúc
        int status = failure != null ? 500 : response.getStatus();
        if (failure != null) {
            access.error("{} {} -> {} ({} ms)", request.getMethod(), path, status, ms, failure);
        } else if (status >= 500) {
            access.error("{} {} -> {} ({} ms)", request.getMethod(), path, status, ms);
        } else if (status >= 400) {
            access.warn("{} {} -> {} ({} ms)", request.getMethod(), path, status, ms);
        } else {
            access.info("{} {} -> {} ({} ms)", request.getMethod(), path, status, ms);
        }
    }

    /** Request async (SSE, streaming): log khi thật sự xong, trên thread của container. */
    private record AccessOnComplete(
            HttpServletRequest request, HttpServletResponse response, String traceId, long start)
            implements AsyncListener {

        @Override
        public void onComplete(AsyncEvent event) {
            MDC.put(MDC_KEY, traceId);
            try {
                logAccess(request, response, event.getThrowable(), start);
            } finally {
                MDC.remove(MDC_KEY);
            }
        }

        @Override
        public void onTimeout(AsyncEvent event) {}

        @Override
        public void onError(AsyncEvent event) {}

        @Override
        public void onStartAsync(AsyncEvent event) {}
    }
}
