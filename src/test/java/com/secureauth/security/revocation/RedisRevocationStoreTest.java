package com.secureauth.security.revocation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.secureauth.config.properties.ForwardedHeaderPolicy;
import com.secureauth.config.properties.SecurityProperties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

class RedisRevocationStoreTest {

    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    private static final UUID SESSION_ID = UUID.fromString("33333333-3333-3333-3333-333333333333");

    private StringRedisTemplate redis;
    private ValueOperations<String, String> values;
    private Clock clock;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redis = mock(StringRedisTemplate.class);
        values = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(values);
        clock = Clock.fixed(NOW, ZoneOffset.UTC);
    }

    @Test
    void revokesTokenWithRemainingLifetimeAndBuffer() {
        store(false).revokeToken("jti-1", NOW.plus(Duration.ofHours(1)), "USER_LOGOUT");

        verify(values).set(
                "secureauth:revoked:jti:jti-1",
                "USER_LOGOUT",
                Duration.ofHours(1).plusMinutes(5));
    }

    @Test
    void revokesWholeSession() {
        store(false).revokeSession(SESSION_ID, NOW.plus(Duration.ofHours(1)), "TOKEN_REUSE");

        verify(values).set(
                "secureauth:revoked:sid:" + SESSION_ID,
                "TOKEN_REUSE",
                Duration.ofHours(1).plusMinutes(5));
    }

    @Test
    void skipsKeysWhoseExpiryIsFarInThePast() {
        store(false).revokeToken("jti-1", NOW.minus(Duration.ofMinutes(10)), "USER_LOGOUT");

        verify(values, never()).set(anyString(), anyString(), any(Duration.class));
    }

    @Test
    void reportsUnavailableWhenRevocationCannotAccessValueOperations() {
        when(redis.opsForValue()).thenReturn(null);

        assertThatThrownBy(() ->
                        store(false).revokeToken("jti-1", NOW.plus(Duration.ofHours(1)), "USER_LOGOUT"))
                .isInstanceOf(RevocationStoreUnavailableException.class);
    }

    @Test
    void reportsRevokedWhenEitherTokenOrSessionKeyExists() {
        when(values.multiGet(List.of(
                        "secureauth:revoked:jti:jti-1",
                        "secureauth:revoked:sid:" + SESSION_ID)))
                .thenReturn(Arrays.asList(null, "TOKEN_REUSE"));

        assertThat(store(false).isRevoked("jti-1", SESSION_ID)).isTrue();
    }

    @Test
    void reportsNotRevokedWhenBothKeysAreAbsent() {
        when(values.multiGet(any())).thenReturn(Arrays.asList(null, null));

        assertThat(store(false).isRevoked("jti-1", SESSION_ID)).isFalse();
    }

    @Test
    void failsClosedWhenRedisCannotBeRead() {
        when(values.multiGet(any())).thenThrow(new RedisConnectionFailureException("down"));

        assertThatThrownBy(() -> store(false).isRevoked("jti-1", SESSION_ID))
                .isInstanceOf(RevocationStoreUnavailableException.class);
    }

    @Test
    void failsClosedWhenRedisReturnsNullInsteadOfAList() {
        when(values.multiGet(any())).thenReturn(null);

        assertThatThrownBy(() -> store(false).isRevoked("jti-1", SESSION_ID))
                .isInstanceOf(RevocationStoreUnavailableException.class)
                .hasMessageContaining("unexpected");
    }

    @Test
    void failsClosedWhenRedisReturnsUnexpectedResultSize() {
        when(values.multiGet(any())).thenReturn(List.of("TOKEN_REUSE"));

        assertThatThrownBy(() -> store(false).isRevoked("jti-1", SESSION_ID))
                .isInstanceOf(RevocationStoreUnavailableException.class)
                .hasMessageContaining("unexpected");
    }

    @Test
    void failsClosedWhenRedisHasNoValueOperations() {
        when(redis.opsForValue()).thenReturn(null);

        assertThatThrownBy(() -> store(false).isRevoked("jti-1", SESSION_ID))
                .isInstanceOf(RevocationStoreUnavailableException.class);
    }

    @Test
    void failsOpenOnUnexpectedResultsOnlyWhenExplicitlyConfigured() {
        when(values.multiGet(any())).thenReturn(null);

        assertThat(store(true).isRevoked("jti-1", SESSION_ID)).isFalse();
    }

    @Test
    void failsOpenOnlyWhenExplicitlyConfigured() {
        when(values.multiGet(any())).thenThrow(new RedisConnectionFailureException("down"));

        assertThat(store(true).isRevoked("jti-1", SESSION_ID)).isFalse();
    }

    @Test
    void revocationWritesAlwaysFailClosed() {
        org.mockito.Mockito.doThrow(new RedisConnectionFailureException("down"))
                .when(values)
                .set(anyString(), anyString(), any(Duration.class));

        assertThatThrownBy(() -> store(true).revokeToken("jti-1", NOW.plusSeconds(60), "LOGOUT"))
                .isInstanceOf(RevocationStoreUnavailableException.class);
    }

    @Test
    void rejectsBlankTokenIds() {
        assertThatThrownBy(() -> store(false).revokeToken(" ", NOW.plusSeconds(60), "LOGOUT"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> store(false).isRevoked(" ", SESSION_ID))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private RedisRevocationStore store(boolean failOpen) {
        return new RedisRevocationStore(
                redis,
                new SecurityProperties(
                        failOpen, List.of(), false, ForwardedHeaderPolicy.REJECT_AMBIGUOUS),
                clock);
    }
}
