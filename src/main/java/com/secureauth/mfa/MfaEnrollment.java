package com.secureauth.mfa;

import java.time.Instant;

/**
 * Values returned once when enrollment starts. The Base32 secret and QR code are not
 * retrievable again after the pending window expires.
 */
public record MfaEnrollment(
        String secret,
        String otpauthUri,
        String qrCodePngBase64,
        Instant expiresAt,
        String issuer,
        int digits,
        int periodSeconds
) {
}
