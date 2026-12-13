package com.secureauth.mfa.web;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * A TOTP or recovery code supplied to an MFA endpoint.
 */
public record MfaCodeRequest(
        @NotBlank(message = "Code is required")
        @Size(max = 64, message = "Code is too long")
        String code
) {
}
