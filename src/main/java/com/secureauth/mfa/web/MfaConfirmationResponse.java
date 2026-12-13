package com.secureauth.mfa.web;

import com.secureauth.auth.AuthTokenResponse;
import java.util.List;

/**
 * Confirmation response. Recovery codes are returned exactly once and never again.
 */
public record MfaConfirmationResponse(
        List<String> recoveryCodes,
        AuthTokenResponse tokens
) {

    public MfaConfirmationResponse {
        recoveryCodes = List.copyOf(recoveryCodes);
    }
}
