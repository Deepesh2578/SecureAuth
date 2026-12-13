package com.secureauth.security.jwt;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Validated access-token claims. Instances only exist after the signature, issuer,
 * audience, key id, token use, and required custom claims have all been verified.
 */
public record AccessTokenClaims(
        UUID userId,
        UUID sessionId,
        String tokenId,
        Set<String> roles,
        boolean mfaAuthenticated,
        Instant issuedAt,
        Instant expiresAt,
        String issuer,
        Set<String> audience
) {

    public AccessTokenClaims {
        roles = Set.copyOf(roles);
        audience = Set.copyOf(audience);
    }
}
