package com.secureauth.common;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

/**
 * Builds request metadata from the resolved client IP and the correlation id established
 * by the request correlation filter.
 */
@Component
public class ClientRequestFactory {

    private final ClientIpResolver clientIpResolver;

    public ClientRequestFactory(ClientIpResolver clientIpResolver) {
        this.clientIpResolver = clientIpResolver;
    }

    public ClientRequest from(HttpServletRequest request) {
        Object attribute = request.getAttribute(ClientRequest.CORRELATION_ID_ATTRIBUTE);
        String correlationId = attribute instanceof String value
                && ClientRequest.isValidCorrelationId(value)
                ? value
                : ClientRequest.resolveCorrelationId(
                        request.getHeader(ClientRequest.CORRELATION_ID_HEADER));

        return new ClientRequest(
                clientIpResolver.resolve(request),
                request.getHeader("User-Agent"),
                correlationId);
    }
}
