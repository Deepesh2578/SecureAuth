package com.secureauth.security.revocation;

/**
 * Raised when revocation state cannot be read or written. With the default
 * fail-closed policy this aborts authentication instead of accepting a token whose
 * revocation status is unknown.
 */
public class RevocationStoreUnavailableException extends RuntimeException {

    public RevocationStoreUnavailableException(String message) {
        super(message);
    }

    public RevocationStoreUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
