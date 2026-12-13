package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * Base type for authentication/registration failures that are safe to return to the
 * client as RFC 9457 problem details.
 */
public abstract class ApiProblemException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    protected ApiProblemException(HttpStatus status, String code, String detail) {
        super(detail);
        this.status = status;
        this.code = code;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getCode() {
        return code;
    }
}
