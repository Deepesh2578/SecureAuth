package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * The supplied TOTP or recovery code was not accepted. The response intentionally does not
 * distinguish an unknown code from a replayed one.
 */
public class MfaVerificationException extends ApiProblemException {

    public MfaVerificationException() {
        super(
                HttpStatus.UNAUTHORIZED,
                "mfa_invalid_code",
                "Multi-factor authentication code is not valid");
    }
}
