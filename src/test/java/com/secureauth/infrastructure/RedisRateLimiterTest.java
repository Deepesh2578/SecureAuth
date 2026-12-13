package com.secureauth.infrastructure;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.exception.RateLimitUnavailableException;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

class RedisRateLimiterTest {

    @Test
    void failsClosedWhenRedisIsUnavailable() {
        RedisRateLimiter limiter = new RedisRateLimiter(new FailingRedisTemplate());

        assertThatThrownBy(() -> limiter.acquire("login-ip:203.0.113.9", 5, Duration.ofMinutes(1)))
                .isInstanceOf(RateLimitUnavailableException.class)
                .hasCauseInstanceOf(RedisConnectionFailureException.class);
    }

    @Test
    void rejectsInvalidArguments() {
        RedisRateLimiter limiter = new RedisRateLimiter(new FailingRedisTemplate());

        assertThatThrownBy(() -> limiter.acquire("", 5, Duration.ofMinutes(1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> limiter.acquire("key", 0, Duration.ofMinutes(1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> limiter.acquire("key", 5, null))
                .isInstanceOf(NullPointerException.class);
    }

    private static final class FailingRedisTemplate extends StringRedisTemplate {

        @Override
        public <T> T execute(RedisScript<T> script, List<String> keys, Object... args) {
            throw new RedisConnectionFailureException("Redis is unavailable");
        }
    }
}
