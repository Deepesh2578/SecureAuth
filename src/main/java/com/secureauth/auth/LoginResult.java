package com.secureauth.auth;

import com.secureauth.mfa.IssuedChallenge;
import com.secureauth.mfa.MfaChallengePurpose;
import com.secureauth.token.IssuedTokens;
import java.time.Instant;

/**
 * Outcome of a successful password check: either a full session, or a short-lived MFA
 * challenge that must be satisfied before any token is issued.
 */
public record LoginResult(
        IssuedTokens tokens,
        String challengeTicket,
        MfaChallengePurpose challengePurpose,
        Instant challengeExpiresAt
) {

    public static LoginResult authenticated(IssuedTokens tokens) {
        return new LoginResult(tokens, null, null, null);
    }

    public static LoginResult challenge(IssuedChallenge challenge) {
        return new LoginResult(
                null, challenge.ticket(), challenge.purpose(), challenge.expiresAt());
    }

    public boolean challengeRequired() {
        return challengeTicket != null;
    }
}
