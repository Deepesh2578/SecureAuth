package com.secureauth.token;

import java.time.Instant;
import java.util.UUID;

/**
 * Result of starting or rotating a session. The raw refresh token is returned exactly
 * once and is never persisted; callers must place it in a secure cookie.
 */
public record IssuedTokens(
        String accessToken,
        String refreshToken,
        UUID sessionId,
        Instant accessTokenExpiresAt,
        Instant refreshTokenExpiresAt,
        boolean mfaAuthenticated
) {
}
