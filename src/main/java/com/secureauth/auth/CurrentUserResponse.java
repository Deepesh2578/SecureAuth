package com.secureauth.auth;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record CurrentUserResponse(
        UUID userId,
        UUID sessionId,
        Set<String> roles,
        boolean mfaAuthenticated,
        Instant expiresAt
) {
}
