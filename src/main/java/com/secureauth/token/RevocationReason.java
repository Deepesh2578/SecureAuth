package com.secureauth.token;

/**
 * Reason a refresh-token family was revoked.
 */
public enum RevocationReason {
    USER_LOGOUT,
    TOKEN_REUSE,
    PASSWORD_CHANGE,
    MFA_RESET,
    MFA_DISABLED,
    MFA_ENROLLED,
    MFA_RECOVERY_LOGIN,
    ADMIN_ACTION,
    SESSION_LIMIT,
    OTHER
}
