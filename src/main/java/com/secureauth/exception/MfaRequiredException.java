package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * Raised when an administrator (or any account with enabled MFA) presents a valid
 * password but has not completed a second factor. No session or token is issued.
 */
public class MfaRequiredException extends ApiProblemException {

    public MfaRequiredException() {
        super(
                HttpStatus.FORBIDDEN,
                "mfa_required",
                "Multi-factor authentication is required for this account");
    }
}
