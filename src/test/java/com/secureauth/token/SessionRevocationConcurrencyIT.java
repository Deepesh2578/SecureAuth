package com.secureauth.token;

import static org.assertj.core.api.Assertions.assertThat;

import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Proves that revoke-all and session creation serialize on the identity row, so a
 * session cannot be inserted between the revoke-all snapshot and its commit.
 */
@SpringBootTest
@ActiveProfiles("test")
@Testcontainers
class SessionRevocationConcurrencyIT {

    private static final String PASSWORD = "Correct-Horse-Battery-9";

    @Container
    @ServiceConnection
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:17-alpine");

    @Container
    static final GenericContainer<?> REDIS =
            new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);

    @DynamicPropertySource
    static void containerProperties(DynamicPropertyRegistry registry) {
        POSTGRES.start();
        REDIS.start();
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private RefreshTokenFamilyRepository familyRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private UserRoleRepository userRoleRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private StringRedisTemplate redisTemplate;

    @AfterEach
    void clearRedis() {
        redisTemplate.execute((RedisCallback<Object>) connection -> {
            connection.serverCommands().flushAll();
            return null;
        });
    }

    @Test
    void revokeAllRevokesExistingSessionsAndLeavesSubsequentSessionActive() {
        User user = createUser();

        IssuedTokens first = startSession(user);
        IssuedTokens second = startSession(user);

        int revoked = refreshTokenService.revokeAllSessions(
                user.getId(), RevocationReason.MFA_ENROLLED);

        assertThat(revoked).isEqualTo(2);
        assertThat(isRevoked(first)).isTrue();
        assertThat(isRevoked(second)).isTrue();

        IssuedTokens after = startSession(user);
        assertThat(isRevoked(after)).isFalse();
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    void startSessionWaitsForTheUserLockUsedByRevokeAll() throws Exception {
        User user = createUser();
        TransactionTemplate transaction = new TransactionTemplate(transactionManager);
        CountDownLatch attempt = new CountDownLatch(1);
        ExecutorService executor = Executors.newSingleThreadExecutor();

        try {
            Future<IssuedTokens> session = executor.submit(() -> {
                attempt.await(5, TimeUnit.SECONDS);
                return startSession(user);
            });

            transaction.executeWithoutResult(status -> {
                userRepository.findByIdForUpdate(user.getId()).orElseThrow();
                attempt.countDown();
                sleep(500);
                assertThat(session.isDone()).isFalse();
            });

            IssuedTokens issued = session.get(10, TimeUnit.SECONDS);
            assertThat(issued.sessionId()).isNotNull();

            refreshTokenService.revokeAllSessions(user.getId(), RevocationReason.USER_LOGOUT);
            assertThat(isRevoked(issued)).isTrue();
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    void revokeAllWaitsForTheSameUserLock() throws Exception {
        User user = createUser();
        IssuedTokens existing = startSession(user);
        TransactionTemplate transaction = new TransactionTemplate(transactionManager);
        CountDownLatch attempt = new CountDownLatch(1);
        ExecutorService executor = Executors.newSingleThreadExecutor();

        try {
            Future<Integer> revocation = executor.submit(() -> {
                attempt.await(5, TimeUnit.SECONDS);
                return refreshTokenService.revokeAllSessions(
                        user.getId(), RevocationReason.MFA_DISABLED);
            });

            transaction.executeWithoutResult(status -> {
                userRepository.findByIdForUpdate(user.getId()).orElseThrow();
                attempt.countDown();
                sleep(500);
                assertThat(revocation.isDone()).isFalse();
            });

            assertThat(revocation.get(10, TimeUnit.SECONDS)).isEqualTo(1);
            assertThat(isRevoked(existing)).isTrue();
        } finally {
            executor.shutdownNow();
        }
    }

    private IssuedTokens startSession(User user) {
        return refreshTokenService.startSession(
                user.getId(), false, "203.0.113.50", "JUnit-Session-Revocation");
    }

    private boolean isRevoked(IssuedTokens tokens) {
        return familyRepository.findById(tokens.sessionId())
                .orElseThrow()
                .getRevokedAt() != null;
    }

    private User createUser() {
        String email = "session-revocation-" + UUID.randomUUID() + "@example.com";
        User user = userRepository.saveAndFlush(
                new User(email, passwordEncoder.encode(PASSWORD), "Session User"));
        Role role = roleRepository.findByName("ROLE_USER").orElseThrow();
        userRoleRepository.saveAndFlush(new UserRole(user.getId(), role.getId()));
        return user;
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while holding the lock", ex);
        }
    }
}
