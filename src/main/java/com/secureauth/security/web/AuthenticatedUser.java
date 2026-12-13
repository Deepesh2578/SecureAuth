package com.secureauth.security.web;

import java.security.Principal;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Authenticated principal built exclusively from validated JWT claims.
 */
public record AuthenticatedUser(
        UUID userId,
        UUID sessionId,
        String tokenId,
        Set<String> roles,
        boolean mfaAuthenticated,
        Instant expiresAt
) implements Principal {

    public AuthenticatedUser {
        roles = Set.copyOf(roles);
    }

    @Override
    public String getName() {
        return userId.toString();
    }
}
