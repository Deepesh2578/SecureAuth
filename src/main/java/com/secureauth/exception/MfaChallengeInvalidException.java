package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * The MFA challenge cookie is missing, expired, already consumed, or not valid for the
 * requested purpose.
 */
public class MfaChallengeInvalidException extends ApiProblemException {

    public MfaChallengeInvalidException() {
        super(
                HttpStatus.UNAUTHORIZED,
                "mfa_challenge_invalid",
                "Multi-factor authentication challenge is not valid");
    }
}
