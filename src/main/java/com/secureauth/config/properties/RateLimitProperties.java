package com.secureauth.config.properties;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "secureauth.rate-limit")
public record RateLimitProperties(
        @NotNull @Valid Bucket loginPerIp,
        @NotNull @Valid Bucket loginPerAccount,
        @NotNull @Valid Bucket registerPerIp,
        @NotNull @Valid Bucket mfaChallengePerIp,
        @NotNull @Valid Bucket mfaVerifyPerTicket,
        @NotNull @Valid Bucket mfaEnrollPerUser,
        @NotNull @Valid Bucket mfaManagePerUser,
        @NotNull @Valid Bucket recoveryRedeemPerUser,
        @NotNull @Valid Bucket refreshPerSession
) {

    public record Bucket(@Min(1) int limit, @NotNull Duration window) {

        public Bucket {
            if (window == null || window.isZero() || window.isNegative()) {
                throw new IllegalArgumentException("rate-limit window must be a positive duration");
            }
        }
    }
}
