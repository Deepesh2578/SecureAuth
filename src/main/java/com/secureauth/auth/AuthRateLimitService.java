package com.secureauth.auth;

import com.secureauth.common.Sha256;
import com.secureauth.config.properties.RateLimitProperties;
import com.secureauth.exception.RateLimitExceededException;
import com.secureauth.infrastructure.RateLimitDecision;
import com.secureauth.infrastructure.RateLimiter;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Applies the configured authentication buckets. Account and token identifiers are
 * hashed before they become Redis keys, so raw emails and refresh tokens never appear in
 * Redis.
 */
@Service
public class AuthRateLimitService {

    private final RateLimiter rateLimiter;
    private final RateLimitProperties properties;

    public AuthRateLimitService(RateLimiter rateLimiter, RateLimitProperties properties) {
        this.rateLimiter = rateLimiter;
        this.properties = properties;
    }

    public void checkLoginIp(String ipAddress) {
        enforce("login-ip:" + ipAddress, properties.loginPerIp());
    }

    public void checkLoginAccount(String normalizedEmail) {
        enforce("login-account:" + Sha256.hex(normalizedEmail), properties.loginPerAccount());
    }

    public void checkRegistration(String ipAddress) {
        enforce("register-ip:" + ipAddress, properties.registerPerIp());
    }

    public void checkRefresh(String rawRefreshToken) {
        enforce("refresh-token:" + Sha256.hex(rawRefreshToken), properties.refreshPerSession());
    }

    public void checkMfaChallengeIp(String ipAddress) {
        enforce("mfa-challenge-ip:" + ipAddress, properties.mfaChallengePerIp());
    }

    public void checkMfaVerifyTicket(String rawTicket) {
        enforce("mfa-ticket:" + Sha256.hex(rawTicket), properties.mfaVerifyPerTicket());
    }

    public void checkMfaEnrollUser(UUID userId) {
        enforce("mfa-enroll:" + userId, properties.mfaEnrollPerUser());
    }

    public void checkMfaManageUser(UUID userId) {
        enforce("mfa-manage:" + userId, properties.mfaManagePerUser());
    }

    public void checkRecoveryRedeemUser(UUID userId) {
        enforce("recovery-redeem:" + userId, properties.recoveryRedeemPerUser());
    }

    private void enforce(String key, RateLimitProperties.Bucket bucket) {
        RateLimitDecision decision =
                rateLimiter.acquire(key, bucket.limit(), bucket.window());
        if (!decision.allowed()) {
            throw new RateLimitExceededException(decision.retryAfterSeconds());
        }
    }
}
