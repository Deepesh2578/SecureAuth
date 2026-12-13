package com.secureauth.exception;

import org.springframework.http.HttpStatus;

/**
 * Deliberately generic credential failure. Unknown accounts, bad passwords, lockouts,
 * and disabled accounts all produce this same response.
 */
public class InvalidCredentialsException extends ApiProblemException {

    public InvalidCredentialsException() {
        super(HttpStatus.UNAUTHORIZED, "invalid_credentials", "Invalid email or password");
    }
}
