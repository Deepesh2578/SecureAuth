package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.common.Sha256;
import com.secureauth.config.properties.RateLimitProperties;
import com.secureauth.exception.RateLimitExceededException;
import com.secureauth.infrastructure.RateLimitDecision;
import com.secureauth.infrastructure.RateLimiter;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class AuthRateLimitServiceTest {

    private static final String EMAIL = "user@example.com";
    private static final String RAW_TOKEN = "raw-refresh-token";

    private final RecordingLimiter limiter = new RecordingLimiter();
    private final AuthRateLimitService service =
            new AuthRateLimitService(limiter, properties());

    @Test
    void hashesEmailInLoginAccountKey() {
        service.checkLoginAccount(EMAIL);

        assertThat(limiter.calls).hasSize(1);
        Call call = limiter.calls.getFirst();
        assertThat(call.key()).isEqualTo("login-account:" + Sha256.hex(EMAIL));
        assertThat(call.key()).doesNotContain(EMAIL);
        assertThat(call.limit()).isEqualTo(7);
        assertThat(call.window()).isEqualTo(Duration.ofMinutes(2));
    }

    @Test
    void usesConfiguredLoginIpBucket() {
        service.checkLoginIp("203.0.113.9");

        assertThat(limiter.calls.getFirst())
                .isEqualTo(new Call("login-ip:203.0.113.9", 20, Duration.ofMinutes(1)));
    }

    @Test
    void hashesRefreshTokenInKey() {
        service.checkRefresh(RAW_TOKEN);

        Call call = limiter.calls.getFirst();
        assertThat(call.key()).isEqualTo("refresh-token:" + Sha256.hex(RAW_TOKEN));
        assertThat(call.key()).doesNotContain(RAW_TOKEN);
        assertThat(call.limit()).isEqualTo(30);
    }

    @Test
    void usesRegisterIpBucket() {
        service.checkRegistration("203.0.113.9");

        assertThat(limiter.calls.getFirst())
                .isEqualTo(new Call("register-ip:203.0.113.9", 5, Duration.ofHours(1)));
    }

    @Test
    void hashesMfaTicketAndUsesTicketBucket() {
        service.checkMfaVerifyTicket(RAW_TOKEN);

        Call call = limiter.calls.getFirst();
        assertThat(call.key()).isEqualTo("mfa-ticket:" + Sha256.hex(RAW_TOKEN));
        assertThat(call.limit()).isEqualTo(5);
        assertThat(call.window()).isEqualTo(Duration.ofMinutes(5));
    }

    @Test
    void usesPerUserBucketsForEnrollmentAndRecovery() {
        UUID userId = UUID.randomUUID();

        service.checkMfaEnrollUser(userId);
        service.checkRecoveryRedeemUser(userId);

        assertThat(limiter.calls.get(0).key()).isEqualTo("mfa-enroll:" + userId);
        assertThat(limiter.calls.get(1).key()).isEqualTo("recovery-redeem:" + userId);
    }

    @Test
    void rejectsWhenBucketIsExhausted() {
        limiter.next.set(new RateLimitDecision(false, 0, 42));

        assertThatThrownBy(() -> service.checkLoginIp("203.0.113.9"))
                .isInstanceOfSatisfying(RateLimitExceededException.class,
                        ex -> assertThat(ex.getRetryAfterSeconds()).isEqualTo(42));
    }

    @Test
    void allowsWhenBucketHasCapacity() {
        limiter.next.set(new RateLimitDecision(true, 3, 60));

        service.checkLoginIp("203.0.113.9");

        assertThat(limiter.calls).hasSize(1);
    }

    private static RateLimitProperties properties() {
        return new RateLimitProperties(
                new RateLimitProperties.Bucket(20, Duration.ofMinutes(1)),
                new RateLimitProperties.Bucket(7, Duration.ofMinutes(2)),
                new RateLimitProperties.Bucket(5, Duration.ofHours(1)),
                new RateLimitProperties.Bucket(60, Duration.ofMinutes(1)),
                new RateLimitProperties.Bucket(5, Duration.ofMinutes(5)),
                new RateLimitProperties.Bucket(5, Duration.ofHours(1)),
                new RateLimitProperties.Bucket(10, Duration.ofHours(1)),
                new RateLimitProperties.Bucket(5, Duration.ofHours(1)),
                new RateLimitProperties.Bucket(30, Duration.ofMinutes(1)));
    }

    private record Call(String key, int limit, Duration window) {
    }

    private static final class RecordingLimiter implements RateLimiter {

        private final List<Call> calls = new ArrayList<>();
        private final AtomicReference<RateLimitDecision> next =
                new AtomicReference<>(new RateLimitDecision(true, 10, 60));

        @Override
        public RateLimitDecision acquire(String key, int limit, Duration window) {
            calls.add(new Call(key, limit, window));
            return next.get();
        }
    }
}
