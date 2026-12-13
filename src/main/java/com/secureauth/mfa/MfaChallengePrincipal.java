package com.secureauth.mfa;

import java.security.Principal;
import java.time.Instant;
import java.util.UUID;

/**
 * Principal for a request authenticated only by an MFA challenge cookie. It is never
 * allowed to reach ordinary authenticated endpoints.
 */
public record MfaChallengePrincipal(
        UUID userId,
        UUID challengeId,
        MfaChallengePurpose purpose,
        Instant expiresAt
) implements Principal {

    @Override
    public String getName() {
        return userId.toString();
    }
}
