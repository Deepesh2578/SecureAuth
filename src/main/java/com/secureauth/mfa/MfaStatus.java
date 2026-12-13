package com.secureauth.mfa;

import java.time.Instant;

/**
 * Current MFA state for the authenticated account.
 */
public record MfaStatus(
        boolean enabled,
        boolean pendingEnrollment,
        Instant pendingExpiresAt,
        Instant confirmedAt,
        Instant lastUsedAt,
        long remainingRecoveryCodes,
        boolean locked,
        Instant lockedUntil
) {
}
