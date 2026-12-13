package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * An operation required an enabled MFA configuration that the account does not have.
 */
public class MfaNotEnabledException extends ApiProblemException {

    public MfaNotEnabledException() {
        super(
                HttpStatus.CONFLICT,
                "mfa_not_enabled",
                "Multi-factor authentication is not enabled");
    }
}
