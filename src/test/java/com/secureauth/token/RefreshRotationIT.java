package com.secureauth.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleId;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.security.jwt.AccessTokenClaims;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.security.revocation.RevocationStore;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Exercises rotation, reuse detection, concurrency, and Redis revocation against real
 * PostgreSQL 17 and Redis containers.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@ActiveProfiles("test")
@Testcontainers
class RefreshRotationIT {

    private static final String BCRYPT_HASH =
            "$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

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
    private JwtService jwtService;

    @Autowired
    private RevocationStore revocationStore;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private UserRoleRepository userRoleRepository;

    @Autowired
    private RefreshTokenFamilyRepository familyRepository;

    @Autowired
    private RefreshTokenRepository tokenRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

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
    void startSessionIssuesTokensAndPreservesMfaState() {
        User user = createUser(true);

        IssuedTokens issued = refreshTokenService.startSession(
                user.getId(), true, "203.0.113.9", "JUnit");

        assertThat(issued.accessToken()).isNotBlank();
        assertThat(issued.refreshToken()).isNotBlank();
        assertThat(issued.sessionId()).isNotNull();
        assertThat(issued.mfaAuthenticated()).isTrue();

        AccessTokenClaims claims = jwtService.parseAccessToken(issued.accessToken());
        assertThat(claims.userId()).isEqualTo(user.getId());
        assertThat(claims.sessionId()).isEqualTo(issued.sessionId());
        assertThat(claims.roles()).contains("ROLE_USER", "ROLE_ADMIN");
        assertThat(claims.mfaAuthenticated()).isTrue();

        RefreshTokenFamily family = familyRepository.findById(issued.sessionId()).orElseThrow();
        assertThat(family.isMfaAuthenticated()).isTrue();
        assertThat(family.getClientIp()).isEqualTo("203.0.113.9");

        assertThat(tokenRepository.findByTokenHash(RefreshTokenHasher.hash(issued.refreshToken())))
                .isPresent();
        assertThat(countTokensWithHash(issued.refreshToken())).isZero();
    }

    @Test
    void passwordOnlySessionDoesNotMintAdministratorRole() {
        User user = createUser(false);

        IssuedTokens issued = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");

        AccessTokenClaims claims = jwtService.parseAccessToken(issued.accessToken());
        assertThat(claims.roles()).contains("ROLE_USER").doesNotContain("ROLE_ADMIN");
        assertThat(claims.mfaAuthenticated()).isFalse();
        assertThat(familyRepository.findById(issued.sessionId()).orElseThrow().isMfaAuthenticated())
                .isFalse();
    }

    @Test
    void administratorCannotStartPasswordOnlySession() {
        User user = createUser(true);

        assertThatThrownBy(() -> refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.MFA_REQUIRED));

        assertThat(familyRepository.countByUserIdAndRevokedAtIsNull(user.getId())).isZero();
    }

    @Test
    void rotationConsumesOldTokenAndKeepsMfaState() {
        User user = createUser(true);
        IssuedTokens first = refreshTokenService.startSession(
                user.getId(), true, "203.0.113.9", "JUnit");

        IssuedTokens second = refreshTokenService.rotate(
                first.refreshToken(), "203.0.113.10", "JUnit-Rotated");

        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());
        assertThat(second.sessionId()).isEqualTo(first.sessionId());
        assertThat(second.mfaAuthenticated()).isTrue();

        AccessTokenClaims claims = jwtService.parseAccessToken(second.accessToken());
        assertThat(claims.mfaAuthenticated()).isTrue();
        assertThat(claims.roles()).contains("ROLE_ADMIN");

        RefreshToken oldToken = tokenRepository
                .findByTokenHash(RefreshTokenHasher.hash(first.refreshToken()))
                .orElseThrow();
        assertThat(oldToken.getUsedAt()).isNotNull();
        assertThat(oldToken.getReplacedByTokenId()).isNotNull();

        RefreshToken replacement = tokenRepository
                .findByTokenHash(RefreshTokenHasher.hash(second.refreshToken()))
                .orElseThrow();
        assertThat(oldToken.getReplacedByTokenId()).isEqualTo(replacement.getId());
        assertThat(replacement.getUsedAt()).isNull();
        assertThat(replacement.getClientIp()).isEqualTo("203.0.113.10");
    }

    @Test
    void reuseWithinGraceDoesNotDestroyWinningSession() {
        User user = createUser(false);
        IssuedTokens first = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");
        IssuedTokens second = refreshTokenService.rotate(first.refreshToken(), "203.0.113.9", "JUnit");

        assertThatThrownBy(() -> refreshTokenService.rotate(
                first.refreshToken(), "203.0.113.9", "JUnit-Replay"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.CONCURRENT_ROTATION));

        assertThat(familyRepository.findById(first.sessionId()).orElseThrow().getRevokedAt()).isNull();
        assertThat(refreshTokenService.rotate(second.refreshToken(), "203.0.113.9", "JUnit")
                .refreshToken()).isNotBlank();
    }

    @Test
    void reuseOutsideGraceRevokesFamilyAndAccessSession() {
        User user = createUser(false);
        IssuedTokens first = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");
        IssuedTokens second = refreshTokenService.rotate(first.refreshToken(), "203.0.113.9", "JUnit");

        jdbcTemplate.update(
                "update refresh_tokens set used_at = now() - interval '10 minutes' where token_hash = ?",
                RefreshTokenHasher.hash(first.refreshToken()));

        assertThatThrownBy(() -> refreshTokenService.rotate(
                first.refreshToken(), "203.0.113.9", "JUnit-Replay"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.REUSE_DETECTED));

        RefreshTokenFamily family = familyRepository.findById(first.sessionId()).orElseThrow();
        assertThat(family.getRevokedAt()).isNotNull();
        assertThat(family.getRevocationReason()).isEqualTo(RevocationReason.TOKEN_REUSE);

        assertThatThrownBy(() -> refreshTokenService.rotate(
                second.refreshToken(), "203.0.113.9", "JUnit"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.REVOKED));

        assertThat(revocationStore.isRevoked("unused-token-id", first.sessionId())).isTrue();
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    void concurrentRotationAllowsExactlyOneWinner() throws Exception {
        User user = createUser(false);
        IssuedTokens first = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");

        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        Callable<Object> rotation = () -> {
            ready.countDown();
            start.await(5, TimeUnit.SECONDS);
            try {
                return refreshTokenService.rotate(first.refreshToken(), "203.0.113.9", "JUnit");
            } catch (RefreshTokenException ex) {
                return ex;
            }
        };

        try {
            List<Future<Object>> futures = List.of(executor.submit(rotation), executor.submit(rotation));
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();

            List<IssuedTokens> winners = new ArrayList<>();
            List<RefreshTokenException> losers = new ArrayList<>();
            for (Future<Object> future : futures) {
                Object result = future.get(20, TimeUnit.SECONDS);
                if (result instanceof IssuedTokens issued) {
                    winners.add(issued);
                } else {
                    losers.add((RefreshTokenException) result);
                }
            }

            assertThat(winners).hasSize(1);
            assertThat(losers).hasSize(1);
            assertThat(losers.get(0).getReason())
                    .isEqualTo(RefreshTokenException.Reason.CONCURRENT_ROTATION);

            assertThat(familyRepository.findById(first.sessionId()).orElseThrow().getRevokedAt()).isNull();
            assertThat(refreshTokenService.rotate(
                    winners.get(0).refreshToken(), "203.0.113.9", "JUnit").refreshToken())
                    .isNotBlank();
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void expiredRefreshTokenIsRejected() {
        User user = createUser(false);
        IssuedTokens issued = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");

        jdbcTemplate.update(
                "update refresh_tokens set issued_at = now() - interval '2 minutes', "
                        + "expires_at = now() - interval '1 minute' where token_hash = ?",
                RefreshTokenHasher.hash(issued.refreshToken()));

        assertThatThrownBy(() -> refreshTokenService.rotate(
                issued.refreshToken(), "203.0.113.9", "JUnit"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.EXPIRED));
    }

    @Test
    void logoutRevokesRefreshFamilyAndAccessSession() {
        User user = createUser(false);
        IssuedTokens issued = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");
        AccessTokenClaims claims = jwtService.parseAccessToken(issued.accessToken());

        Optional<UUID> revoked =
                refreshTokenService.revokeSessionByToken(issued.refreshToken(), RevocationReason.USER_LOGOUT);

        assertThat(revoked).contains(issued.sessionId());
        assertThat(familyRepository.findById(issued.sessionId()).orElseThrow().getRevocationReason())
                .isEqualTo(RevocationReason.USER_LOGOUT);
        assertThat(revocationStore.isRevoked(claims.tokenId(), claims.sessionId())).isTrue();

        assertThatThrownBy(() -> refreshTokenService.rotate(
                issued.refreshToken(), "203.0.113.9", "JUnit"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.REVOKED));
    }

    @Test
    void disabledAccountCannotRotate() {
        User user = createUser(false);
        IssuedTokens issued = refreshTokenService.startSession(
                user.getId(), false, "203.0.113.9", "JUnit");

        jdbcTemplate.update("update users set status = 'DISABLED' where id = ?", user.getId());

        assertThatThrownBy(() -> refreshTokenService.rotate(
                issued.refreshToken(), "203.0.113.9", "JUnit"))
                .isInstanceOfSatisfying(RefreshTokenException.class, ex -> assertThat(ex.getReason())
                        .isEqualTo(RefreshTokenException.Reason.ACCOUNT_NOT_ACTIVE));
    }

    @Test
    void roleRemovalTakesEffectOnTheNextRotationButNotTheCurrentToken() {
        User user = createUser(true);
        IssuedTokens first = refreshTokenService.startSession(
                user.getId(), true, "203.0.113.9", "JUnit");

        assertThat(jwtService.parseAccessToken(first.accessToken()).roles())
                .contains("ROLE_USER", "ROLE_ADMIN");

        userRoleRepository.deleteById(new UserRoleId(user.getId(), roleId("ROLE_ADMIN")));
        userRoleRepository.flush();

        IssuedTokens second = refreshTokenService.rotate(
                first.refreshToken(), "203.0.113.9", "JUnit");

        assertThat(jwtService.parseAccessToken(second.accessToken()).roles())
                .contains("ROLE_USER")
                .doesNotContain("ROLE_ADMIN");

        // The already-issued token keeps its claim until it expires. The default lifetime
        // is ten minutes and configuration caps it at one hour.
        assertThat(jwtService.parseAccessToken(first.accessToken()).roles())
                .contains("ROLE_ADMIN");
    }

    private User createUser(boolean administrator) {
        String email = "rotation-" + UUID.randomUUID() + "@example.com";
        User user = userRepository.saveAndFlush(new User(email, BCRYPT_HASH, "Rotation User"));
        userRoleRepository.saveAndFlush(new UserRole(user.getId(), roleId("ROLE_USER")));
        if (administrator) {
            userRoleRepository.saveAndFlush(new UserRole(user.getId(), roleId("ROLE_ADMIN")));
        }
        return user;
    }

    private UUID roleId(String name) {
        Role role = roleRepository.findByName(name).orElseThrow();
        return role.getId();
    }

    private int countTokensWithHash(String rawToken) {
        Integer count = jdbcTemplate.queryForObject(
                "select count(*) from refresh_tokens where token_hash = ?",
                Integer.class,
                rawToken);
        return count == null ? 0 : count;
    }
}
