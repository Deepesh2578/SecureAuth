package com.secureauth.infrastructure;

import com.secureauth.exception.RateLimitUnavailableException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

/**
 * Redis-backed fixed-window limiter.
 *
 * <p>The increment and first-window expiry happen in one Lua script, so concurrent
 * requests cannot race the TTL. A Redis outage fails closed: the caller receives a 503
 * instead of silently losing throttling.</p>
 */
@Component
public class RedisRateLimiter implements RateLimiter {

    static final String KEY_PREFIX = "secureauth:ratelimit:";

    private static final RedisScript<List> INCREMENT_SCRIPT = new DefaultRedisScript<>("""
            local current = redis.call('INCR', KEYS[1])
            if current == 1 then
                redis.call('PEXPIRE', KEYS[1], ARGV[1])
            end
            local ttl = redis.call('PTTL', KEYS[1])
            return {current, ttl}
            """, List.class);

    private final StringRedisTemplate redis;

    public RedisRateLimiter(StringRedisTemplate redis) {
        this.redis = Objects.requireNonNull(redis, "redis");
    }

    @Override
    public RateLimitDecision acquire(String key, int limit, Duration window) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(window, "window");
        if (key.isBlank()) {
            throw new IllegalArgumentException("key must not be blank");
        }
        if (limit < 1) {
            throw new IllegalArgumentException("limit must be positive");
        }

        long windowMillis = Math.max(1, window.toMillis());
        try {
            List<?> result = redis.execute(
                    INCREMENT_SCRIPT,
                    List.of(KEY_PREFIX + key),
                    Long.toString(windowMillis));
            if (result == null || result.size() < 2) {
                throw new RateLimitUnavailableException(
                        new IllegalStateException("Rate-limit script returned no result"));
            }

            long current = asLong(result.get(0));
            long ttlMillis = asLong(result.get(1));
            if (ttlMillis <= 0) {
                ttlMillis = windowMillis;
            }
            long retryAfterSeconds = Math.max(1, (ttlMillis + 999) / 1000);
            return new RateLimitDecision(
                    current <= limit,
                    limit - current,
                    retryAfterSeconds);
        } catch (DataAccessException ex) {
            throw new RateLimitUnavailableException(ex);
        }
    }

    private static long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String string) {
            return Long.parseLong(string);
        }
        throw new RateLimitUnavailableException(
                new IllegalStateException("Unexpected rate-limit script value: " + value));
    }
}
