package com.secureauth.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Fixed-window behaviour against a real Redis 7 instance.
 */
@Testcontainers
class RedisRateLimiterIT {

    @Container
    static final GenericContainer<?> REDIS =
            new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    private LettuceConnectionFactory connectionFactory;
    private StringRedisTemplate template;
    private RedisRateLimiter limiter;

    @BeforeEach
    void setUp() {
        connectionFactory = new LettuceConnectionFactory(
                REDIS.getHost(), REDIS.getMappedPort(6379));
        connectionFactory.afterPropertiesSet();
        template = new StringRedisTemplate(connectionFactory);
        template.afterPropertiesSet();
        limiter = new RedisRateLimiter(template);
        flush();
    }

    @AfterEach
    void tearDown() {
        try {
            flush();
        } finally {
            connectionFactory.destroy();
        }
    }

    @Test
    void allowsExactlyTheConfiguredLimitAndReportsRemaining() {
        String key = "test:" + UUID.randomUUID();

        RateLimitDecision first = limiter.acquire(key, 3, Duration.ofMinutes(1));
        RateLimitDecision second = limiter.acquire(key, 3, Duration.ofMinutes(1));
        RateLimitDecision third = limiter.acquire(key, 3, Duration.ofMinutes(1));
        RateLimitDecision fourth = limiter.acquire(key, 3, Duration.ofMinutes(1));

        assertThat(first.allowed()).isTrue();
        assertThat(first.remaining()).isEqualTo(2);
        assertThat(second.allowed()).isTrue();
        assertThat(second.remaining()).isEqualTo(1);
        assertThat(third.allowed()).isTrue();
        assertThat(third.remaining()).isZero();
        assertThat(fourth.allowed()).isFalse();
        assertThat(fourth.remaining()).isZero();
        assertThat(fourth.retryAfterSeconds()).isBetween(1L, 60L);

        Long ttl = template.getExpire(RedisRateLimiter.KEY_PREFIX + key);
        assertThat(ttl).isNotNull().isPositive();
    }

    @Test
    @Timeout(10)
    void windowExpiryAllowsNewRequests() throws InterruptedException {
        String key = "window:" + UUID.randomUUID();

        assertThat(limiter.acquire(key, 1, Duration.ofSeconds(1)).allowed()).isTrue();
        assertThat(limiter.acquire(key, 1, Duration.ofSeconds(1)).allowed()).isFalse();

        Thread.sleep(1_200);

        assertThat(limiter.acquire(key, 1, Duration.ofSeconds(1)).allowed()).isTrue();
    }

    @Test
    void rejectedRequestsDoNotExtendTheWindow() {
        String key = "fixed:" + UUID.randomUUID();

        limiter.acquire(key, 1, Duration.ofMinutes(1));
        Long ttlAfterFirst = template.getExpire(RedisRateLimiter.KEY_PREFIX + key);
        limiter.acquire(key, 1, Duration.ofMinutes(1));
        Long ttlAfterRejected = template.getExpire(RedisRateLimiter.KEY_PREFIX + key);

        assertThat(ttlAfterRejected).isNotNull().isPositive();
        assertThat(ttlAfterRejected).isLessThanOrEqualTo(ttlAfterFirst);
    }

    private void flush() {
        template.execute((RedisCallback<Object>) connection -> {
            RedisConnection redis = connection;
            redis.serverCommands().flushAll();
            return null;
        });
    }
}
