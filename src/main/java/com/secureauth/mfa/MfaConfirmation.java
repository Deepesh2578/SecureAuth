package com.secureauth.mfa;

import com.secureauth.token.IssuedTokens;
import java.util.List;

/**
 * Result of confirming enrollment: a fresh MFA-authenticated session plus the one-time
 * recovery codes.
 */
public record MfaConfirmation(
        IssuedTokens tokens, List<String> recoveryCodes, String actorEmail) {

    public MfaConfirmation {
        recoveryCodes = List.copyOf(recoveryCodes);
    }
}
