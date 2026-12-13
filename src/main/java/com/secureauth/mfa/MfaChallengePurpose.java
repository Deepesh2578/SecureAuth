package com.secureauth.mfa;

/**
 * Why an MFA challenge was issued. A challenge can only be used for the endpoints that
 * match its purpose.
 */
public enum MfaChallengePurpose {
    LOGIN,
    ENROLL
}
