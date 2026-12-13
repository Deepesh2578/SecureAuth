package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * An account attempted to enroll again while MFA is already enabled.
 */
public class MfaAlreadyEnabledException extends ApiProblemException {

    public MfaAlreadyEnabledException() {
        super(
                HttpStatus.CONFLICT,
                "mfa_already_enabled",
                "Multi-factor authentication is already enabled");
    }
}
