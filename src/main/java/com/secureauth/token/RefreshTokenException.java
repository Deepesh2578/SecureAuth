package com.secureauth.token;

/**
 * Authentication failure while starting, rotating, or revoking a refresh session.
 */
public class RefreshTokenException extends RuntimeException {

    public enum Reason {
        INVALID,
        EXPIRED,
        REVOKED,
        REUSE_DETECTED,
        CONCURRENT_ROTATION,
        ACCOUNT_NOT_ACTIVE,
        MFA_REQUIRED,
        SESSION_EXPIRED
    }

    private final Reason reason;

    public RefreshTokenException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}
