package com.secureauth.config.properties;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "secureauth.auth")
public record AuthProperties(
        @NotNull Duration refreshTokenTtl,
        @NotNull Duration refreshFamilyMaxLifetime,
        @NotNull Duration refreshReuseGrace,
        @Min(10) @Max(14) int bcryptStrength,
        @Min(12) @Max(64) int passwordMinLength,
        @Min(12) @Max(72) int passwordMaxLength,
        @Min(3) @Max(20) int failedLoginMaxAttempts,
        @NotNull Duration failedLoginLockDuration,
        @NotBlank String refreshCookieName,
        boolean refreshCookieSecure,
        @NotBlank String refreshCookieSameSite,
        @NotBlank String refreshCookiePath
) {

    private static final Set<String> ALLOWED_SAME_SITE_VALUES = Set.of("Strict", "Lax", "None");

    public AuthProperties {
        requirePositive(refreshTokenTtl, "secureauth.auth.refresh-token-ttl");
        requirePositive(refreshFamilyMaxLifetime, "secureauth.auth.refresh-family-max-lifetime");

        if (refreshReuseGrace == null || refreshReuseGrace.isNegative()) {
            throw new IllegalArgumentException("secureauth.auth.refresh-reuse-grace must be zero or positive");
        }
        if (refreshReuseGrace.compareTo(Duration.ofMinutes(1)) > 0) {
            throw new IllegalArgumentException("secureauth.auth.refresh-reuse-grace must not exceed 1m");
        }
        if (refreshTokenTtl != null
                && refreshFamilyMaxLifetime != null
                && refreshFamilyMaxLifetime.compareTo(refreshTokenTtl) < 0) {
            throw new IllegalArgumentException(
                    "secureauth.auth.refresh-family-max-lifetime must be greater than or equal to refresh-token-ttl");
        }
        if (passwordMinLength > passwordMaxLength) {
            throw new IllegalArgumentException(
                    "secureauth.auth.password-min-length must not exceed password-max-length");
        }
        if (failedLoginLockDuration == null
                || failedLoginLockDuration.compareTo(Duration.ofMinutes(1)) < 0
                || failedLoginLockDuration.compareTo(Duration.ofHours(24)) > 0) {
            throw new IllegalArgumentException(
                    "secureauth.auth.failed-login-lock-duration must be between 1m and 24h");
        }
        if (refreshCookieSameSite != null) {
            refreshCookieSameSite = switch (refreshCookieSameSite.toLowerCase(Locale.ROOT)) {
                case "strict" -> "Strict";
                case "lax" -> "Lax";
                case "none" -> "None";
                default -> throw new IllegalArgumentException(
                        "secureauth.auth.refresh-cookie-same-site must be one of " + ALLOWED_SAME_SITE_VALUES);
            };
        }
        if ("None".equals(refreshCookieSameSite) && !refreshCookieSecure) {
            throw new IllegalArgumentException(
                    "secureauth.auth.refresh-cookie-secure must be true when SameSite=None");
        }
        if (refreshCookieName != null
                && refreshCookieName.startsWith("__Secure-")
                && !refreshCookieSecure) {
            throw new IllegalArgumentException(
                    "secureauth.auth.refresh-cookie-secure must be true for a __Secure- cookie");
        }
        if (refreshCookiePath != null && !refreshCookiePath.startsWith("/")) {
            throw new IllegalArgumentException("secureauth.auth.refresh-cookie-path must start with '/'");
        }
    }

    private static void requirePositive(Duration value, String property) {
        if (value == null || value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(property + " must be a positive duration");
        }
    }
}
