package com.secureauth.mfa.web;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Password step-up required before an authenticated user can start MFA enrollment.
 */
public record MfaEnrollReauthRequest(
        @NotBlank(message = "Password is required")
        @Size(max = 72, message = "Password is too long")
        String password
) {
}
