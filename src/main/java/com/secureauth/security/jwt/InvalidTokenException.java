package com.secureauth.security.jwt;

/**
 * Raised when an access token cannot be trusted. Callers must treat every instance as
 * an authentication failure and must not distinguish between the underlying causes in
 * responses returned to clients.
 */
public class InvalidTokenException extends RuntimeException {

    public InvalidTokenException(String message) {
        super(message);
    }

    public InvalidTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
