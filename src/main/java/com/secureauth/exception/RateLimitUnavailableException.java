package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * Raised when Redis cannot evaluate a rate-limit bucket. Authentication fails closed
 * rather than silently removing the throttling control.
 */
public class RateLimitUnavailableException extends ApiProblemException {

    public RateLimitUnavailableException(Throwable cause) {
        super(
                HttpStatus.SERVICE_UNAVAILABLE,
                "rate_limit_unavailable",
                "Authentication is temporarily unavailable");
        initCause(cause);
    }
}
