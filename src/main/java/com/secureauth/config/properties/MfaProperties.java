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
@ConfigurationProperties(prefix = "secureauth.mfa")
public record MfaProperties(
        @NotBlank String issuer,
        @Min(6) @Max(8) int digits,
        @Min(15) @Max(120) int periodSeconds,
        @Min(0) @Max(2) int window,
        @NotNull Duration pendingTtl,
        @NotNull Duration challengeTtl,
        @Min(1) @Max(10) int maxAttempts,
        @Min(1) @Max(20) int recoveryCodeCount,
        @NotNull Duration lockDuration,
        @NotBlank String cookieName,
        boolean cookieSecure,
        @NotBlank String cookieSameSite,
        @NotBlank String cookiePath
) {

    private static final Set<String> ALLOWED_SAME_SITE_VALUES = Set.of("Strict", "Lax", "None");

    public MfaProperties {
        if (pendingTtl == null || pendingTtl.isZero() || pendingTtl.isNegative()) {
            throw new IllegalArgumentException("secureauth.mfa.pending-ttl must be a positive duration");
        }
        if (pendingTtl.compareTo(Duration.ofMinutes(30)) > 0) {
            throw new IllegalArgumentException("secureauth.mfa.pending-ttl must not exceed 30m");
        }
        if (challengeTtl == null
                || challengeTtl.compareTo(Duration.ofMinutes(1)) < 0
                || challengeTtl.compareTo(Duration.ofMinutes(15)) > 0) {
            throw new IllegalArgumentException(
                    "secureauth.mfa.challenge-ttl must be between 1m and 15m");
        }
        if (lockDuration == null
                || lockDuration.compareTo(Duration.ofMinutes(1)) < 0
                || lockDuration.compareTo(Duration.ofHours(24)) > 0) {
            throw new IllegalArgumentException(
                    "secureauth.mfa.lock-duration must be between 1m and 24h");
        }
        if (cookieSameSite != null) {
            cookieSameSite = switch (cookieSameSite.toLowerCase(Locale.ROOT)) {
                case "strict" -> "Strict";
                case "lax" -> "Lax";
                case "none" -> "None";
                default -> throw new IllegalArgumentException(
                        "secureauth.mfa.cookie-same-site must be one of " + ALLOWED_SAME_SITE_VALUES);
            };
        }
        if ("None".equals(cookieSameSite) && !cookieSecure) {
            throw new IllegalArgumentException(
                    "secureauth.mfa.cookie-secure must be true when SameSite=None");
        }
        if (cookieName != null && cookieName.startsWith("__Secure-") && !cookieSecure) {
            throw new IllegalArgumentException(
                    "secureauth.mfa.cookie-secure must be true for a __Secure- cookie");
        }
        if (cookiePath != null && !cookiePath.startsWith("/")) {
            throw new IllegalArgumentException("secureauth.mfa.cookie-path must start with '/'");
        }
    }
}
