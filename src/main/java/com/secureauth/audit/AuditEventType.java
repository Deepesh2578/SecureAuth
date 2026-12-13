package com.secureauth.audit;

/**
 * Stable audit event names. Changing a value is a breaking change for log consumers.
 */
public final class AuditEventType {

    public static final String USER_REGISTERED = "USER_REGISTERED";
    public static final String REGISTRATION_DUPLICATE = "REGISTRATION_DUPLICATE";
    public static final String LOGIN_SUCCEEDED = "LOGIN_SUCCEEDED";
    public static final String LOGIN_FAILED = "LOGIN_FAILED";
    public static final String LOGIN_MFA_REQUIRED = "LOGIN_MFA_REQUIRED";
    public static final String LOGIN_MFA_ENROLLMENT_REQUIRED = "LOGIN_MFA_ENROLLMENT_REQUIRED";
    public static final String ACCOUNT_LOCKED = "ACCOUNT_LOCKED";
    public static final String LOGOUT = "LOGOUT";
    public static final String TOKEN_REUSE_DETECTED = "TOKEN_REUSE_DETECTED";
    public static final String REFRESH_REJECTED = "REFRESH_REJECTED";
    public static final String MFA_CHALLENGE_ISSUED = "MFA_CHALLENGE_ISSUED";
    public static final String MFA_CHALLENGE_REJECTED = "MFA_CHALLENGE_REJECTED";
    public static final String MFA_VERIFIED = "MFA_VERIFIED";
    public static final String MFA_VERIFICATION_FAILED = "MFA_VERIFICATION_FAILED";
    public static final String MFA_LOCKED = "MFA_LOCKED";
    public static final String MFA_ENROLLMENT_STARTED = "MFA_ENROLLMENT_STARTED";
    public static final String MFA_ENROLLED = "MFA_ENROLLED";
    public static final String MFA_DISABLED = "MFA_DISABLED";
    public static final String MFA_RECOVERY_CODE_USED = "MFA_RECOVERY_CODE_USED";
    public static final String MFA_RECOVERY_CODES_REGENERATED = "MFA_RECOVERY_CODES_REGENERATED";
    public static final String MFA_REAUTH_FAILED = "MFA_REAUTH_FAILED";

    private AuditEventType() {
    }
}
