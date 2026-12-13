package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * Registration input that passed bean validation but violates the authentication policy.
 * The field name is returned; the rejected value is never echoed.
 */
public class RegistrationValidationException extends ApiProblemException {

    private final String field;

    public RegistrationValidationException(String field, String detail) {
        super(HttpStatus.BAD_REQUEST, "validation_error", detail);
        this.field = field;
    }

    public String getField() {
        return field;
    }
}
