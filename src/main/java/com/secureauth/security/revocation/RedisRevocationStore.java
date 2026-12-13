package com.secureauth.security.revocation;

import com.secureauth.config.properties.SecurityProperties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.stereotype.Component;

/**
 * Redis-backed revocation with TTLs matching the remaining token lifetime.
 *
 * <p>Read failures are fail-closed by default: an unavailable Redis instance makes
 * authentication fail rather than accepting a potentially revoked token. The
 * {@code secureauth.security.revocation-fail-open} property exists only for explicitly
 * chosen availability trade-offs.</p>
 */
@Component
public class RedisRevocationStore implements RevocationStore {

    private static final Logger log = LoggerFactory.getLogger(RedisRevocationStore.class);

    private static final String TOKEN_KEY_PREFIX = "secureauth:revoked:jti:";
    private static final String SESSION_KEY_PREFIX = "secureauth:revoked:sid:";
    private static final Duration TTL_BUFFER = Duration.ofMinutes(5);

    private final StringRedisTemplate redis;
    private final SecurityProperties properties;
    private final Clock clock;

    @Autowired
    public RedisRevocationStore(StringRedisTemplate redis, SecurityProperties properties, Clock clock) {
        this.redis = Objects.requireNonNull(redis, "redis");
        this.properties = Objects.requireNonNull(properties, "properties");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void revokeToken(String tokenId, Instant expiresAt, String reason) {
        revoke(TOKEN_KEY_PREFIX + requireValue(tokenId, "tokenId"), expiresAt, reason);
    }

    @Override
    public void revokeSession(UUID sessionId, Instant expiresAt, String reason) {
        revoke(SESSION_KEY_PREFIX + Objects.requireNonNull(sessionId, "sessionId"), expiresAt, reason);
    }

    private void revoke(String key, Instant expiresAt, String reason) {
        Objects.requireNonNull(expiresAt, "expiresAt");
        Objects.requireNonNull(reason, "reason");

        Duration ttl = Duration.between(clock.instant(), expiresAt).plus(TTL_BUFFER);
        if (ttl.isNegative() || ttl.isZero()) {
            return;
        }

        try {
            ValueOperations<String, String> values = redis.opsForValue();
            if (values == null) {
                throw new RevocationStoreUnavailableException(
                        "Revocation store returned no value operations");
            }
            values.set(key, reason, ttl);
        } catch (DataAccessException ex) {
            throw new RevocationStoreUnavailableException("Unable to record token revocation", ex);
        }
    }

    @Override
    public boolean isRevoked(String tokenId, UUID sessionId) {
        String tokenKey = TOKEN_KEY_PREFIX + requireValue(tokenId, "tokenId");
        String sessionKey = SESSION_KEY_PREFIX + Objects.requireNonNull(sessionId, "sessionId");

        ValueOperations<String, String> values = redis.opsForValue();
        if (values == null) {
            return unavailable("Revocation store returned no value operations");
        }

        try {
            List<String> result = values.multiGet(List.of(tokenKey, sessionKey));
            if (result == null || result.size() != 2) {
                // A missing list (or an unexpected number of slots) means the store could not
                // answer the question. Treating it as "not revoked" would fail open.
                return unavailable("Revocation store returned an unexpected result");
            }
            return result.stream().anyMatch(Objects::nonNull);
        } catch (DataAccessException ex) {
            return unavailable("Unable to read revocation state", ex);
        }
    }

    private boolean unavailable(String message) {
        return unavailable(message, null);
    }

    private boolean unavailable(String message, Throwable cause) {
        if (properties.revocationFailOpen()) {
            if (cause == null) {
                log.warn("{}; accepting token because fail-open is enabled", message);
            } else {
                log.warn("{}; accepting token because fail-open is enabled", message, cause);
            }
            return false;
        }
        if (cause == null) {
            throw new RevocationStoreUnavailableException(message);
        }
        throw new RevocationStoreUnavailableException(message, cause);
    }

    private static String requireValue(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
        return value;
    }
}
