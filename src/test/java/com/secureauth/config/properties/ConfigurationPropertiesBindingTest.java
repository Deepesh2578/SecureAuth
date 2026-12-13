package com.secureauth.config.properties;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

class ConfigurationPropertiesBindingTest {

    private static final Map<String, String> BASE_PROPERTIES = Map.ofEntries(
            Map.entry("secureauth.jwt.issuer", "https://secureauth.test"),
            Map.entry("secureauth.jwt.audience", "secureauth-test"),
            Map.entry("secureauth.jwt.key-id", "test-key"),
            Map.entry("secureauth.jwt.private-key-path", "./secrets/test/jwt-private.pem"),
            Map.entry("secureauth.jwt.access-token-ttl", "10m"),
            Map.entry("secureauth.jwt.clock-skew", "30s"),

            Map.entry("secureauth.crypto.totp-enc-key",
                    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
            Map.entry("secureauth.crypto.totp-enc-key-id", "test-v1"),
            Map.entry("secureauth.crypto.recovery-code-pepper",
                    "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="),

            Map.entry("secureauth.auth.refresh-token-ttl", "30d"),
            Map.entry("secureauth.auth.refresh-family-max-lifetime", "90d"),
            Map.entry("secureauth.auth.refresh-reuse-grace", "10s"),
            Map.entry("secureauth.auth.bcrypt-strength", "12"),
            Map.entry("secureauth.auth.password-min-length", "12"),
            Map.entry("secureauth.auth.password-max-length", "64"),
            Map.entry("secureauth.auth.failed-login-max-attempts", "5"),
            Map.entry("secureauth.auth.failed-login-lock-duration", "15m"),
            Map.entry("secureauth.auth.refresh-cookie-name", "__Secure-sa_rt"),
            Map.entry("secureauth.auth.refresh-cookie-secure", "true"),
            Map.entry("secureauth.auth.refresh-cookie-same-site", "Strict"),
            Map.entry("secureauth.auth.refresh-cookie-path", "/api/v1/auth"),

            Map.entry("secureauth.mfa.issuer", "SecureAuth"),
            Map.entry("secureauth.mfa.digits", "6"),
            Map.entry("secureauth.mfa.period-seconds", "30"),
            Map.entry("secureauth.mfa.window", "1"),
            Map.entry("secureauth.mfa.pending-ttl", "15m"),
            Map.entry("secureauth.mfa.challenge-ttl", "5m"),
            Map.entry("secureauth.mfa.max-attempts", "5"),
            Map.entry("secureauth.mfa.recovery-code-count", "10"),
            Map.entry("secureauth.mfa.lock-duration", "15m"),
            Map.entry("secureauth.mfa.cookie-name", "__Secure-sa_mfa"),
            Map.entry("secureauth.mfa.cookie-secure", "true"),
            Map.entry("secureauth.mfa.cookie-same-site", "Strict"),
            Map.entry("secureauth.mfa.cookie-path", "/api/v1/auth"),

            Map.entry("secureauth.rate-limit.login-per-ip.limit", "20"),
            Map.entry("secureauth.rate-limit.login-per-ip.window", "1m"),
            Map.entry("secureauth.rate-limit.login-per-account.limit", "5"),
            Map.entry("secureauth.rate-limit.login-per-account.window", "1m"),
            Map.entry("secureauth.rate-limit.register-per-ip.limit", "5"),
            Map.entry("secureauth.rate-limit.register-per-ip.window", "1h"),
            Map.entry("secureauth.rate-limit.mfa-challenge-per-ip.limit", "60"),
            Map.entry("secureauth.rate-limit.mfa-challenge-per-ip.window", "1m"),
            Map.entry("secureauth.rate-limit.mfa-verify-per-ticket.limit", "5"),
            Map.entry("secureauth.rate-limit.mfa-verify-per-ticket.window", "5m"),
            Map.entry("secureauth.rate-limit.mfa-enroll-per-user.limit", "5"),
            Map.entry("secureauth.rate-limit.mfa-enroll-per-user.window", "1h"),
            Map.entry("secureauth.rate-limit.mfa-manage-per-user.limit", "10"),
            Map.entry("secureauth.rate-limit.mfa-manage-per-user.window", "1h"),
            Map.entry("secureauth.rate-limit.recovery-redeem-per-user.limit", "5"),
            Map.entry("secureauth.rate-limit.recovery-redeem-per-user.window", "1h"),
            Map.entry("secureauth.rate-limit.refresh-per-session.limit", "30"),
            Map.entry("secureauth.rate-limit.refresh-per-session.window", "1m"),

            Map.entry("secureauth.cors.allowed-origins", "http://localhost:3000"),
            Map.entry("secureauth.security.revocation-fail-open", "false"),
            Map.entry("secureauth.security.hsts-enabled", "false"),

            Map.entry("secureauth.request.max-body-bytes", "65536"),
            Map.entry("secureauth.request.max-nesting-depth", "64"),
            Map.entry("secureauth.request.max-string-length", "16384"),
            Map.entry("secureauth.request.max-number-length", "100")
    );

    @Test
    void bindsAndNormalizesAllProperties() {
        runner().run(context -> {
            assertThat(context).hasNotFailed();

            JwtProperties jwt = context.getBean(JwtProperties.class);
            assertThat(jwt.accessTokenTtl()).isEqualTo(Duration.ofMinutes(10));
            assertThat(jwt.clockSkew()).isEqualTo(Duration.ofSeconds(30));

            AuthProperties auth = context.getBean(AuthProperties.class);
            assertThat(auth.refreshCookieSameSite()).isEqualTo("Strict");
            assertThat(auth.refreshFamilyMaxLifetime()).isEqualTo(Duration.ofDays(90));
            assertThat(auth.failedLoginMaxAttempts()).isEqualTo(5);
            assertThat(auth.failedLoginLockDuration()).isEqualTo(Duration.ofMinutes(15));

            MfaProperties mfa = context.getBean(MfaProperties.class);
            assertThat(mfa.challengeTtl()).isEqualTo(Duration.ofMinutes(5));
            assertThat(mfa.window()).isEqualTo(1);
            assertThat(mfa.cookieName()).isEqualTo("__Secure-sa_mfa");
            assertThat(mfa.cookieSameSite()).isEqualTo("Strict");

            RateLimitProperties rateLimit = context.getBean(RateLimitProperties.class);
            assertThat(rateLimit.loginPerIp().limit()).isEqualTo(20);
            assertThat(rateLimit.loginPerIp().window()).isEqualTo(Duration.ofMinutes(1));
            assertThat(rateLimit.mfaVerifyPerTicket().window()).isEqualTo(Duration.ofMinutes(5));

            CorsProperties cors = context.getBean(CorsProperties.class);
            assertThat(cors.allowedOrigins()).containsExactly("http://localhost:3000");

            CryptoProperties crypto = context.getBean(CryptoProperties.class);
            assertThat(crypto.totpEncKeyId()).isEqualTo("test-v1");

            SecurityProperties security = context.getBean(SecurityProperties.class);
            assertThat(security.revocationFailOpen()).isFalse();
            assertThat(security.trustedProxies()).isEmpty();
            assertThat(security.hstsEnabled()).isFalse();
            assertThat(security.forwardedHeaderPolicy())
                    .isEqualTo(ForwardedHeaderPolicy.REJECT_AMBIGUOUS);

            RequestLimitsProperties requestLimits = context.getBean(RequestLimitsProperties.class);
            assertThat(requestLimits.maxBodyBytes()).isEqualTo(65_536);
            assertThat(requestLimits.maxNestingDepth()).isEqualTo(64);
            assertThat(requestLimits.maxStringLength()).isEqualTo(16_384);
            assertThat(requestLimits.maxNumberLength()).isEqualTo(100);
        });
    }

    @Test
    void bindsExplicitForwardedHeaderPolicy() {
        runnerWith("secureauth.security.forwarded-header-policy", "FORWARDED").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(SecurityProperties.class).forwardedHeaderPolicy())
                    .isEqualTo(ForwardedHeaderPolicy.FORWARDED);
        });
    }

    @Test
    void normalizesSameSiteCaseInsensitively() {
        runnerWith("secureauth.auth.refresh-cookie-same-site", "lax").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(AuthProperties.class).refreshCookieSameSite()).isEqualTo("Lax");
        });
    }

    @Test
    void rejectsAccessTokenTtlAboveOneHour() {
        runnerWith("secureauth.jwt.access-token-ttl", "2h").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining("must not exceed 1h");
        });
    }

    @Test
    void rejectsInsecureSameSiteNoneCookie() {
        runnerWith(
                "secureauth.auth.refresh-cookie-same-site", "None",
                "secureauth.auth.refresh-cookie-secure", "false"
        ).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("refresh-cookie-secure must be true when SameSite=None");
        });
    }

    @Test
    void rejectsCorsOriginWithPath() {
        runnerWith("secureauth.cors.allowed-origins", "https://app.example.com/login").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining("must not contain a path");
        });
    }

    @Test
    void rejectsWrongLengthEncryptionKey() {
        runnerWith("secureauth.crypto.totp-enc-key", "AAAA").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining("must decode to exactly 32 bytes");
        });
    }

    @Test
    void rejectsFamilyLifetimeShorterThanRefreshTokenTtl() {
        runnerWith("secureauth.auth.refresh-family-max-lifetime", "1d").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("refresh-family-max-lifetime must be greater than or equal");
        });
    }

    @Test
    void rejectsLockDurationOutsideSafeRange() {
        runnerWith("secureauth.auth.failed-login-lock-duration", "30s").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("failed-login-lock-duration must be between 1m and 24h");
        });
    }

    @Test
    void rejectsChallengeTtlOutsideSafeRange() {
        runnerWith("secureauth.mfa.challenge-ttl", "30m").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("challenge-ttl must be between 1m and 15m");
        });
    }

    @Test
    void rejectsInsecureMfaSameSiteNoneCookie() {
        runnerWith(
                "secureauth.mfa.cookie-same-site", "None",
                "secureauth.mfa.cookie-secure", "false"
        ).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("mfa.cookie-secure must be true when SameSite=None");
        });
    }

    @Test
    void rejectsSecurePrefixedMfaCookieWithoutSecureFlag() {
        runnerWith("secureauth.mfa.cookie-secure", "false").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("mfa.cookie-secure must be true for a __Secure- cookie");
        });
    }

    @Test
    void rejectsSecurePrefixedRefreshCookieWithoutSecureFlag() {
        runnerWith("secureauth.auth.refresh-cookie-secure", "false").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("auth.refresh-cookie-secure must be true for a __Secure- cookie");
        });
    }

    private ApplicationContextRunner runner() {
        return runnerWith();
    }

    private ApplicationContextRunner runnerWith(String... overrides) {
        Map<String, String> properties = new LinkedHashMap<>(BASE_PROPERTIES);
        for (int i = 0; i < overrides.length; i += 2) {
            properties.put(overrides[i], overrides[i + 1]);
        }

        String[] values = properties.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .toArray(String[]::new);

        return new ApplicationContextRunner()
                .withUserConfiguration(PropertiesConfig.class)
                .withPropertyValues(values);
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties({
            JwtProperties.class,
            CryptoProperties.class,
            AuthProperties.class,
            MfaProperties.class,
            RateLimitProperties.class,
            CorsProperties.class,
            SecurityProperties.class,
            RequestLimitsProperties.class
    })
    static class PropertiesConfig {
    }
}
