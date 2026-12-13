package com.secureauth.security.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.ForwardedHeaderPolicy;
import com.secureauth.config.properties.SecurityProperties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Verifies real Redis TTLs and the fail-closed read path against a Redis container.
 */
@Testcontainers
@Timeout(60)
class RedisRevocationIT {

    @Container
    static final GenericContainer<?> REDIS =
            new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    private LettuceConnectionFactory factory;

    @AfterEach
    void tearDown() {
        if (factory != null) {
            factory.destroy();
        }
    }

    @Test
    void storesRevocationsWithTtlAndFailsClosedWhenRedisIsUnavailable() {
        factory = new LettuceConnectionFactory(
                new RedisStandaloneConfiguration(REDIS.getHost(), REDIS.getMappedPort(6379)),
                LettuceClientConfiguration.builder()
                        .commandTimeout(Duration.ofSeconds(1))
                        .build());
        factory.afterPropertiesSet();
        StringRedisTemplate redisTemplate = new StringRedisTemplate(factory);
        redisTemplate.afterPropertiesSet();

        RedisRevocationStore store = new RedisRevocationStore(
                redisTemplate,
                new SecurityProperties(
                        false, List.of(), false, ForwardedHeaderPolicy.REJECT_AMBIGUOUS),
                Clock.systemUTC());

        String tokenId = "jti-" + UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        Instant expiry = Instant.now().plus(Duration.ofHours(1));

        store.revokeToken(tokenId, expiry, "USER_LOGOUT");
        store.revokeSession(sessionId, expiry, "TOKEN_REUSE");

        assertThat(store.isRevoked(tokenId, UUID.randomUUID())).isTrue();
        assertThat(store.isRevoked("unrelated", sessionId)).isTrue();

        Long tokenTtl = redisTemplate.getExpire("secureauth:revoked:jti:" + tokenId);
        Long sessionTtl = redisTemplate.getExpire("secureauth:revoked:sid:" + sessionId);
        assertThat(tokenTtl).isPositive().isLessThanOrEqualTo(Duration.ofHours(1).plusMinutes(5).toSeconds());
        assertThat(sessionTtl).isPositive().isLessThanOrEqualTo(Duration.ofHours(1).plusMinutes(5).toSeconds());

        REDIS.stop();

        assertThatThrownBy(() -> store.isRevoked("unrelated", UUID.randomUUID()))
                .isInstanceOf(RevocationStoreUnavailableException.class);
    }
}
