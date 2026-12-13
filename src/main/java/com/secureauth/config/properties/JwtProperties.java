package com.secureauth.config.properties;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.nio.file.Path;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "secureauth.jwt")
public record JwtProperties(
        @NotBlank String issuer,
        @NotBlank String audience,
        @NotBlank String keyId,
        @NotNull Path privateKeyPath,
        @NotNull Duration accessTokenTtl,
        @NotNull Duration clockSkew
) {

    public JwtProperties {
        requirePositive(accessTokenTtl, "secureauth.jwt.access-token-ttl");
        requireNonNegative(clockSkew, "secureauth.jwt.clock-skew");

        if (accessTokenTtl != null && accessTokenTtl.compareTo(Duration.ofHours(1)) > 0) {
            throw new IllegalArgumentException("secureauth.jwt.access-token-ttl must not exceed 1h");
        }
        if (clockSkew != null && clockSkew.compareTo(Duration.ofMinutes(5)) > 0) {
            throw new IllegalArgumentException("secureauth.jwt.clock-skew must not exceed 5m");
        }
    }

    private static void requirePositive(Duration value, String property) {
        if (value == null || value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(property + " must be a positive duration");
        }
    }

    private static void requireNonNegative(Duration value, String property) {
        if (value == null || value.isNegative()) {
            throw new IllegalArgumentException(property + " must be zero or positive");
        }
    }
}
