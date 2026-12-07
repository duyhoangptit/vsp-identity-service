package com.vsp.identity.shared.infrastructure.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.servlet.DispatcherType;
import java.net.URI;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.http.HttpMethod;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class TraceIdFilterTest {

    private final TraceIdFilter filter = new TraceIdFilter();

    @AfterEach
    void clearMdc() {
        MDC.clear();
    }

    @Test
    void sinhTraceIdMoiGanVaoHeaderVaMdcRoiDonMdc() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/items");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicReference<String> seen = new AtomicReference<>();

        filter.doFilter(request, response, (req, res) -> seen.set(MDC.get(TraceIdFilter.MDC_KEY)));

        String header = response.getHeader(TraceIdFilter.HEADER);
        assertThat(header).matches("[0-9a-f]{32}");
        assertThat(seen.get()).isEqualTo(header);
        assertThat(MDC.get(TraceIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void dungLaiTraceIdHopLeTuRequest() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/items");
        request.addHeader(TraceIdFilter.HEADER, "0AF7651916CD43DD8448EB211C80319C");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getHeader(TraceIdFilter.HEADER)).isEqualTo("0af7651916cd43dd8448eb211c80319c");
    }

    @Test
    void boQuaTraceIdKhongHopLeTuRequest() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/items");
        request.addHeader(TraceIdFilter.HEADER, "abc\n2026-01-01 INFO fake-log-line");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getHeader(TraceIdFilter.HEADER)).matches("[0-9a-f]{32}");
    }

    @Test
    void loiVanCoHeaderVaMdcDuocDon() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThatThrownBy(() -> filter.doFilter(request, response, (req, res) -> {
                    throw new IllegalStateException("boom");
                }))
                .hasMessage("boom");

        assertThat(response.getHeader(TraceIdFilter.HEADER)).matches("[0-9a-f]{32}");
        assertThat(MDC.get(TraceIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void errorDispatchGiuNguyenTraceIdCuaRequestGoc() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/items");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        String traceId = response.getHeader(TraceIdFilter.HEADER);

        // Tomcat forward sang /error trên cùng request sau khi reset response
        request.setDispatcherType(DispatcherType.ERROR);
        request.setRequestURI("/error");
        MockHttpServletResponse errorResponse = new MockHttpServletResponse();
        AtomicReference<String> seen = new AtomicReference<>();
        filter.doFilter(request, errorResponse, (req, res) -> seen.set(MDC.get(TraceIdFilter.MDC_KEY)));

        assertThat(errorResponse.getHeader(TraceIdFilter.HEADER)).isEqualTo(traceId);
        assertThat(seen.get()).isEqualTo(traceId);
        assertThat(MDC.get(TraceIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void propagationGanTraceIdHienTaiVaoLoiGoiRa() throws Exception {
        MDC.put(TraceIdFilter.MDC_KEY, "0af7651916cd43dd8448eb211c80319c");
        MockClientHttpRequest outbound = new MockClientHttpRequest(HttpMethod.GET, URI.create("http://other/api"));

        TraceIdFilter.propagation().intercept(outbound, new byte[0], (req, body) -> null);

        assertThat(outbound.getHeaders().getFirst(TraceIdFilter.HEADER)).isEqualTo("0af7651916cd43dd8448eb211c80319c");
    }
}
