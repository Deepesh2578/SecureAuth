package com.secureauth.config.properties;

import jakarta.validation.constraints.NotBlank;
import java.util.Arrays;
import java.util.Base64;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "secureauth.crypto")
public record CryptoProperties(
        @NotBlank String totpEncKey,
        @NotBlank String totpEncKeyId,
        @NotBlank String recoveryCodePepper
) {

    public CryptoProperties {
        requireAes256Key(totpEncKey, "secureauth.crypto.totp-enc-key");
        requireAes256Key(recoveryCodePepper, "secureauth.crypto.recovery-code-pepper");
    }

    private static void requireAes256Key(String value, String property) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(property + " is required");
        }

        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(property + " must be valid Base64", ex);
        }

        try {
            if (decoded.length != 32) {
                throw new IllegalArgumentException(property + " must decode to exactly 32 bytes");
            }
        } finally {
            Arrays.fill(decoded, (byte) 0);
        }
    }
}
