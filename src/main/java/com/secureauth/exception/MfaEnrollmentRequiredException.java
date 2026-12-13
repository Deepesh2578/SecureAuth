package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * The administrator authenticated with a password but has no confirmed MFA enrollment.
 * Only the restricted enrollment flow is available; no usable token is issued.
 */
public class MfaEnrollmentRequiredException extends ApiProblemException {

    public MfaEnrollmentRequiredException() {
        super(
                HttpStatus.FORBIDDEN,
                "mfa_enrollment_required",
                "Multi-factor authentication enrollment is required for this account");
    }
}
