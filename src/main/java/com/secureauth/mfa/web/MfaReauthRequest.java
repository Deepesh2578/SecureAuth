package com.secureauth.mfa.web;

import com.secureauth.mfa.MfaFactor;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Re-authentication fields for disabling MFA or regenerating recovery codes. The password
 * is checked without incrementing the login lockout counter; MFA attempts are rate-limited
 * and counted separately.
 */
public record MfaReauthRequest(
        @NotBlank(message = "Password is required")
        @Size(max = 72, message = "Password is too long")
        String password,

        @NotBlank(message = "Code is required")
        @Size(max = 64, message = "Code is too long")
        String code,

        MfaFactor factor
) {

    public MfaReauthRequest {
        if (factor == null) {
            factor = MfaFactor.TOTP;
        }
    }
}
