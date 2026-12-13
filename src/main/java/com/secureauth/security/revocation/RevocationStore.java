package com.secureauth.security.revocation;

import java.time.Instant;
import java.util.UUID;

/**
 * Revocation state for access tokens and whole sessions.
 *
 * <p>Token ids are individual access tokens ({@code jti}); session ids are refresh-token
 * family ids ({@code sid}). Revoking a session invalidates every access token minted for
 * that login without tracking each token.</p>
 */
public interface RevocationStore {

    void revokeToken(String tokenId, Instant expiresAt, String reason);

    void revokeSession(UUID sessionId, Instant expiresAt, String reason);

    /**
     * Returns {@code true} if either the individual token or its session is revoked.
     * Implementations apply the configured fail-open/fail-closed policy.
     */
    boolean isRevoked(String tokenId, UUID sessionId);
}
