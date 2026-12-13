package com.secureauth.security.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.secureauth.common.ClientRequest;
import jakarta.servlet.FilterChain;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RequestCorrelationFilterTest {

    private final RequestCorrelationFilter filter = new RequestCorrelationFilter();

    @AfterEach
    void clearMdc() {
        MDC.clear();
    }

    @Test
    void echoesValidCorrelationIdAndClearsMdc() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(ClientRequest.CORRELATION_ID_HEADER, "request-123");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicReference<String> duringChain = new AtomicReference<>();

        FilterChain chain = (servletRequest, servletResponse) ->
                duringChain.set(MDC.get(RequestCorrelationFilter.MDC_KEY));
        filter.doFilter(request, response, chain);

        assertThat(response.getHeader(ClientRequest.CORRELATION_ID_HEADER))
                .isEqualTo("request-123");
        assertThat(request.getAttribute(ClientRequest.CORRELATION_ID_ATTRIBUTE))
                .isEqualTo("request-123");
        assertThat(duringChain).hasValue("request-123");
        assertThat(MDC.get(RequestCorrelationFilter.MDC_KEY)).isNull();
    }

    @Test
    void replacesInvalidCorrelationId() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(ClientRequest.CORRELATION_ID_HEADER, "bad value!");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (servletRequest, servletResponse) -> {
        });

        assertThat(response.getHeader(ClientRequest.CORRELATION_ID_HEADER))
                .matches("[0-9a-f-]{36}");
    }
}
