package com.secureauth.security.web;

import com.secureauth.common.ClientRequest;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Establishes a request correlation id before security processing.
 *
 * <p>The id is exposed as a response header, stored on the request for audit records, and
 * placed in the logging MDC so structured logs can be joined with audit events.</p>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class RequestCorrelationFilter extends OncePerRequestFilter {

    public static final String MDC_KEY = "correlationId";

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String correlationId = ClientRequest.resolveCorrelationId(
                request.getHeader(ClientRequest.CORRELATION_ID_HEADER));

        request.setAttribute(ClientRequest.CORRELATION_ID_ATTRIBUTE, correlationId);
        response.setHeader(ClientRequest.CORRELATION_ID_HEADER, correlationId);
        MDC.put(MDC_KEY, correlationId);
        try {
            filterChain.doFilter(request, response);
        } finally {
            MDC.remove(MDC_KEY);
        }
    }
}
