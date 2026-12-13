package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * Too many failed MFA attempts triggered the temporary MFA lock.
 */
public class MfaLockedException extends ApiProblemException {

    public MfaLockedException() {
        super(
                HttpStatus.TOO_MANY_REQUESTS,
                "mfa_locked",
                "Multi-factor authentication is temporarily locked");
    }
}
