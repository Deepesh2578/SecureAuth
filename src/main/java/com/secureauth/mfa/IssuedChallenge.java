package com.secureauth.mfa;

import java.time.Instant;

/**
 * Raw challenge ticket and its metadata. The raw ticket is returned exactly once so it can
 * be placed in the HttpOnly MFA cookie; only its digest is persisted.
 */
public record IssuedChallenge(String ticket, MfaChallengePurpose purpose, Instant expiresAt) {
}
