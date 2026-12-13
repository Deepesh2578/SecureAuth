package com.secureauth.auth;

import com.secureauth.token.IssuedTokens;
import java.time.Clock;
import java.time.Duration;

/**
 * Login/refresh response. The refresh token is only ever sent as an HttpOnly cookie.
 */
public record AuthTokenResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        boolean mfaAuthenticated
) {

    public static AuthTokenResponse from(IssuedTokens tokens, Clock clock) {
        long expiresIn = Math.max(
                0, Duration.between(clock.instant(), tokens.accessTokenExpiresAt()).toSeconds());
        return new AuthTokenResponse(
                tokens.accessToken(), "Bearer", expiresIn, tokens.mfaAuthenticated());
    }
}
