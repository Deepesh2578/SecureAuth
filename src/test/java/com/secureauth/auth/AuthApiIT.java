package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureauth.audit.AuditEvent;
import com.secureauth.audit.AuditEventRepository;
import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.common.ClientRequest;
import com.secureauth.mfa.MfaConfiguration;
import com.secureauth.mfa.MfaConfigurationRepository;
import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.security.jwt.AccessTokenClaims;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.token.RefreshTokenFamilyRepository;
import com.secureauth.token.RefreshTokenHasher;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * End-to-end HTTP tests for registration, password login, refresh, logout, and MFA
 * refusal, backed by PostgreSQL 17 and Redis 7.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class AuthApiIT {

    private static final String PASSWORD = "Correct-Horse-Battery-9";
    private static final String ALLOWED_ORIGIN = "http://localhost";
    private static final String REFRESH_COOKIE = "sa_rt";
    private static final String MFA_COOKIE = "sa_mfa";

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
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private UserRoleRepository userRoleRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private MfaConfigurationRepository mfaConfigurationRepository;

    @Autowired
    private AuditEventRepository auditEventRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private RefreshTokenFamilyRepository refreshTokenFamilyRepository;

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
    void registrationStoresNormalizedEmailWithOnlyUserRole() throws Exception {
        String email = "  New.User-" + UUID.randomUUID() + "@Example.COM ";
        String normalized = email.strip().toLowerCase(Locale.ROOT);

        MvcResult result = register(email);

        assertThat(result.getResponse().getStatus()).isEqualTo(202);
        assertThat(result.getResponse().getHeader(HttpHeaders.CACHE_CONTROL))
                .contains("no-store");
        assertThat(result.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .noneMatch(value -> value.startsWith(REFRESH_COOKIE + "="));

        User user = userRepository.findByEmailIgnoreCase(normalized).orElseThrow();
        assertThat(user.getEmail()).isEqualTo(normalized);
        assertThat(passwordEncoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
        assertThat(userRoleRepository.findRoleNamesByUserId(user.getId()))
                .containsExactly("ROLE_USER");

        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(user.getId(), PageRequest.of(0, 10))
                .getContent();
        assertThat(events).extracting(AuditEvent::getEventType)
                .contains(AuditEventType.USER_REGISTERED);
    }

    @Test
    void duplicateRegistrationIsIndistinguishableFromNewRegistration() throws Exception {
        String email = "duplicate-" + UUID.randomUUID() + "@example.com";

        MvcResult first = register(email);
        MvcResult second = register(email);

        assertThat(first.getResponse().getStatus()).isEqualTo(202);
        assertThat(second.getResponse().getStatus()).isEqualTo(202);
        assertThat(second.getResponse().getContentAsString())
                .isEqualTo(first.getResponse().getContentAsString());

        Integer users = jdbcTemplate.queryForObject(
                "select count(*) from users where lower(email) = lower(?)",
                Integer.class,
                email);
        assertThat(users).isEqualTo(1);
    }

    @Test
    void registrationRejectsMalformedEmailAndWeakPassword() throws Exception {
        mockMvc.perform(postJson(
                        "/api/v1/auth/register",
                        registrationBody("not-an-email", PASSWORD),
                        csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("validation_error"))
                .andExpect(jsonPath("$.field").value("email"));

        String email = "weak-" + UUID.randomUUID() + "@example.com";
        mockMvc.perform(postJson(
                        "/api/v1/auth/register",
                        registrationBody(email, "short"),
                        csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("validation_error"))
                .andExpect(jsonPath("$.field").value("password"));

        assertThat(userRepository.existsByEmailIgnoreCase(email)).isFalse();
    }

    @Test
    void loginWithUnknownAccountReturnsGenericUnauthorized() throws Exception {
        mockMvc.perform(postJson(
                        "/api/v1/auth/login",
                        loginBody("missing-" + UUID.randomUUID() + "@example.com", PASSWORD),
                        csrf()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"))
                .andExpect(jsonPath("$.detail").value("Invalid email or password"))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));
    }

    @Test
    void overlongMultibytePasswordIsRejectedAsUnauthorizedAndAuditedWithCorrelationId()
            throws Exception {
        String email = "overlong-" + UUID.randomUUID() + "@example.com";
        register(email);
        String correlationId = "it-login-" + UUID.randomUUID();

        mockMvc.perform(postJson(
                                "/api/v1/auth/login",
                                // 40 characters is within the request limit, but 80 UTF-8 bytes
                                // exceeds the BCrypt input limit.
                                loginBody(email, "ä".repeat(40)),
                                csrf())
                        .header("X-Request-Id", correlationId))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"))
                .andExpect(header().string("X-Request-Id", correlationId))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        assertThat(latestLoginFailureCorrelation(email, "password_too_long"))
                .isEqualTo(correlationId);
    }

    @Test
    void loginWithValidPasswordReturnsAccessTokenAndHardenedRefreshCookie() throws Exception {
        String email = "login-" + UUID.randomUUID() + "@example.com";
        register(email);

        MvcResult result = login(email, PASSWORD);

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(result.getResponse().getHeader(HttpHeaders.CACHE_CONTROL))
                .contains("no-store");

        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        assertThat(body.get("accessToken").asText()).isNotBlank();
        assertThat(body.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(body.get("expiresIn").asLong()).isPositive();
        assertThat(body.get("mfaAuthenticated").asBoolean()).isFalse();

        String setCookie = refreshSetCookie(result);
        assertThat(setCookie).contains("HttpOnly");
        assertThat(setCookie).contains("Path=/api/v1/auth");
        assertThat(setCookie).contains("SameSite=Strict");

        AccessTokenClaims claims = jwtService.parseAccessToken(body.get("accessToken").asText());
        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        assertThat(claims.userId()).isEqualTo(user.getId());
        assertThat(claims.roles()).containsExactly("ROLE_USER");
        assertThat(claims.mfaAuthenticated()).isFalse();
    }

    @Test
    void loginSuccessIsAuditedExactlyOnceWithActorAndCorrelation() throws Exception {
        String email = "audit-login-ok-" + UUID.randomUUID() + "@example.com";
        register(email);
        String correlationId = "login-ok-" + UUID.randomUUID();

        mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD), csrf())
                        .header(ClientRequest.CORRELATION_ID_HEADER, correlationId))
                .andExpect(status().isOk());

        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(user.getId(), PageRequest.of(0, 50))
                .getContent();
        List<AuditEvent> successes = events.stream()
                .filter(event -> AuditEventType.LOGIN_SUCCEEDED.equals(event.getEventType()))
                .toList();

        assertThat(successes).hasSize(1);
        assertThat(successes.get(0).getOutcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(successes.get(0).getUserId()).isEqualTo(user.getId());
        assertThat(successes.get(0).getActorEmail()).isEqualTo(email);
        assertThat(successes.get(0).getCorrelationId()).isEqualTo(correlationId);
        assertThat(successes.get(0).getDetails()).containsKey("sessionId");
    }

    @Test
    void loginFailureIsAuditedExactlyOnceAndNeverAsSuccess() throws Exception {
        String email = "audit-login-fail-" + UUID.randomUUID() + "@example.com";
        register(email);
        String correlationId = "login-fail-" + UUID.randomUUID();

        mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, "Wrong-Password-9"), csrf())
                        .header(ClientRequest.CORRELATION_ID_HEADER, correlationId))
                .andExpect(status().isUnauthorized());

        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(user.getId(), PageRequest.of(0, 50))
                .getContent();

        assertThat(events).noneMatch(event ->
                AuditEventType.LOGIN_SUCCEEDED.equals(event.getEventType()));
        List<AuditEvent> failures = events.stream()
                .filter(event -> AuditEventType.LOGIN_FAILED.equals(event.getEventType()))
                .toList();
        assertThat(failures).hasSize(1);
        assertThat(failures.get(0).getOutcome()).isEqualTo(AuditOutcome.FAILURE);
        assertThat(failures.get(0).getUserId()).isEqualTo(user.getId());
        assertThat(failures.get(0).getActorEmail()).isEqualTo(email);
        assertThat(failures.get(0).getCorrelationId()).isEqualTo(correlationId);
    }

    @Test
    void repeatedWrongPasswordsLockAccountAndExpiredLockIsCleared() throws Exception {
        String email = "lockout-" + UUID.randomUUID() + "@example.com";
        register(email);

        for (int attempt = 0; attempt < 5; attempt++) {
            mockMvc.perform(postJson(
                            "/api/v1/auth/login", loginBody(email, "Wrong-Password-9"), csrf()))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("invalid_credentials"));
        }

        User locked = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        assertThat(locked.getFailedLoginAttempts()).isEqualTo(5);
        assertThat(locked.getLockedUntil()).isNotNull();

        mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));

        jdbcTemplate.update(
                "update users set locked_until = now() - interval '1 minute' where id = ?",
                locked.getId());

        MvcResult recovered = login(email, PASSWORD);
        assertThat(recovered.getResponse().getStatus()).isEqualTo(200);

        User cleared = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        assertThat(cleared.getFailedLoginAttempts()).isZero();
        assertThat(cleared.getLockedUntil()).isNull();
        assertThat(cleared.getLastLoginAt()).isNotNull();
    }

    @Test
    void disabledAccountIsRejectedLikeBadCredentials() throws Exception {
        String email = "disabled-" + UUID.randomUUID() + "@example.com";
        register(email);
        jdbcTemplate.update(
                "update users set status = 'DISABLED' where lower(email) = lower(?)", email);

        mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));
    }

    @Test
    void administratorWithoutMfaReceivesEnrollmentChallengeAndNoSession() throws Exception {
        String email = "admin-" + UUID.randomUUID() + "@example.com";
        User admin = createUser(email, PASSWORD, "ROLE_USER", "ROLE_ADMIN");

        mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("mfa_enrollment_required"))
                .andExpect(jsonPath("$.methods[0]").value("totp"))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE))
                .andExpect(cookie().exists("sa_mfa"));

        Integer sessions = jdbcTemplate.queryForObject(
                "select count(*) from refresh_token_families where user_id = ?",
                Integer.class,
                admin.getId());
        assertThat(sessions).isZero();
    }

    @Test
    void mfaEnrolledAccountReceivesLoginChallengeWithoutPasswordOnlySession() throws Exception {
        String email = "mfa-" + UUID.randomUUID() + "@example.com";
        register(email);
        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();

        MfaConfiguration configuration =
                new MfaConfiguration(user.getId(), new byte[32], "test-v1");
        configuration.confirm(Instant.now());
        mfaConfigurationRepository.saveAndFlush(configuration);

        mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("mfa_required"))
                .andExpect(jsonPath("$.methods[0]").value("totp"))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE))
                .andExpect(cookie().exists("sa_mfa"));
    }

    @Test
    void meRequiresBearerTokenAndReturnsSessionClaims() throws Exception {
        mockMvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Authentication required"));

        String email = "me-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        String accessToken = objectMapper.readTree(login.getResponse().getContentAsString())
                .get("accessToken")
                .asText();

        mockMvc.perform(get("/api/v1/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"))
                .andExpect(jsonPath("$.mfaAuthenticated").value(false))
                .andExpect(jsonPath("$.sessionId").isNotEmpty());
    }

    @Test
    void refreshRotatesTokenAndRejectsOldTokenWithinGrace() throws Exception {
        String email = "refresh-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        Cookie firstRefresh = refreshCookie(login);
        String firstAccessToken = accessToken(login);
        String correlationId = "refresh-concurrent-" + UUID.randomUUID();

        MvcResult rotated = refresh(firstRefresh);
        assertThat(rotated.getResponse().getStatus()).isEqualTo(200);
        Cookie secondRefresh = refreshCookie(rotated);
        assertThat(secondRefresh.getValue()).isNotEqualTo(firstRefresh.getValue());
        assertThat(accessToken(rotated)).isNotEqualTo(firstAccessToken);

        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), firstRefresh)
                        .header(ClientRequest.CORRELATION_ID_HEADER, correlationId))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("refresh_in_progress"))
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "1"))
                // A concurrent loser must not clear the cookie installed by the winner.
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        // The concurrent loser is audited exactly once as a rejection, never as reuse.
        Integer rejections = jdbcTemplate.queryForObject(
                "select count(*) from audit_events where correlation_id = ?"
                        + " and event_type = 'REFRESH_REJECTED' and outcome = 'FAILURE'",
                Integer.class,
                correlationId);
        assertThat(rejections).isEqualTo(1);
        Integer reuseEvents = jdbcTemplate.queryForObject(
                "select count(*) from audit_events where correlation_id = ?"
                        + " and event_type = 'TOKEN_REUSE_DETECTED'",
                Integer.class,
                correlationId);
        assertThat(reuseEvents).isZero();

        assertThat(refresh(secondRefresh).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void refreshReuseOutsideGraceIsAuditedExactlyOnceAndRevokesFamily() throws Exception {
        String email = "audit-refresh-reuse-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        Cookie firstRefresh = refreshCookie(login);
        String correlationId = "refresh-reuse-" + UUID.randomUUID();

        MvcResult rotated = refresh(firstRefresh);
        assertThat(rotated.getResponse().getStatus()).isEqualTo(200);
        Cookie secondRefresh = refreshCookie(rotated);

        jdbcTemplate.update(
                "update refresh_tokens set used_at = now() - interval '10 minutes'"
                        + " where token_hash = ?",
                RefreshTokenHasher.hash(firstRefresh.getValue()));

        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), firstRefresh)
                        .header(ClientRequest.CORRELATION_ID_HEADER, correlationId))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_invalid"));

        // Detected reuse revokes the family, so the winning replacement is rejected too.
        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), secondRefresh))
                .andExpect(status().isUnauthorized());

        Integer events = jdbcTemplate.queryForObject(
                "select count(*) from audit_events where correlation_id = ?",
                Integer.class,
                correlationId);
        assertThat(events).isEqualTo(1);
        String reason = jdbcTemplate.queryForObject(
                "select details ->> 'reason' from audit_events"
                        + " where correlation_id = ? and event_type = 'TOKEN_REUSE_DETECTED'"
                        + " and outcome = 'FAILURE'",
                String.class,
                correlationId);
        assertThat(reason).isEqualTo("reuse_detected");
    }

    @Test
    void refreshWithoutCookieClearsSessionCookie() throws Exception {
        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_invalid"))
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0));
    }

    @Test
    void logoutRevokesRefreshSessionAndClearsCookie() throws Exception {
        String email = "logout-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        Cookie refresh = refreshCookie(login);

        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf(), refresh))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0))
                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL, containsString("no-store")));

        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), refresh))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_invalid"));
    }

    @Test
    void logoutRevokesTheAccessTokenAsWellAsTheRefreshSession() throws Exception {
        String email = "logout-access-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        String accessToken = accessToken(login);

        mockMvc.perform(get("/api/v1/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk());

        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf(), refreshCookie(login)))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutSuccessIsAuditedExactlyOnceWithActorAttribution() throws Exception {
        String email = "audit-logout-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        String accessToken = accessToken(login);
        Cookie refresh = refreshCookie(login);
        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        String correlationId = "logout-ok-" + UUID.randomUUID();

        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf(), refresh)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                        .header(ClientRequest.CORRELATION_ID_HEADER, correlationId))
                .andExpect(status().isNoContent());

        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(user.getId(), PageRequest.of(0, 50))
                .getContent()
                .stream()
                .filter(event -> AuditEventType.LOGOUT.equals(event.getEventType()))
                .toList();

        assertThat(events).hasSize(1);
        assertThat(events.get(0).getOutcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(events.get(0).getUserId()).isEqualTo(user.getId());
        assertThat(events.get(0).getCorrelationId()).isEqualTo(correlationId);
        assertThat(events.get(0).getDetails()).containsKey("sessionId");
    }

    @Test
    void logoutWithoutRefreshCookieIsIdempotentAndClearsCookies() throws Exception {
        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf()))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0))
                .andExpect(cookie().maxAge(MFA_COOKIE, 0))
                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL, containsString("no-store")));
    }

    @Test
    void logoutWithInvalidRefreshCookieClearsCookiesWithoutServerError() throws Exception {
        Cookie invalid = new Cookie(REFRESH_COOKIE, "not-a-real-refresh-token");

        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf(), invalid))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0))
                .andExpect(cookie().maxAge(MFA_COOKIE, 0));
    }

    @Test
    void logoutWithExpiredRefreshCookieStillRevokesTheFamilyAndClearsCookies() throws Exception {
        String email = "logout-expired-" + UUID.randomUUID() + "@example.com";
        register(email);
        MvcResult login = login(email, PASSWORD);
        Cookie refresh = refreshCookie(login);
        UUID sessionId = jwtService.parseAccessToken(accessToken(login)).sessionId();

        jdbcTemplate.update(
                "update refresh_tokens set issued_at = now() - interval '2 days',"
                        + " expires_at = now() - interval '1 day' where family_id = ?",
                sessionId);

        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf(), refresh))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0));

        assertThat(refreshTokenFamilyRepository.findById(sessionId).orElseThrow().getRevokedAt())
                .isNotNull();
    }

    @Test
    void logoutRejectedByMissingCsrfDoesNotRevokeTheSession() throws Exception {
        String email = "logout-csrf-" + UUID.randomUUID() + "@example.com";
        register(email);
        Cookie refresh = refreshCookie(login(email, PASSWORD));

        mockMvc.perform(post("/api/v1/auth/logout")
                        .header(HttpHeaders.ORIGIN, ALLOWED_ORIGIN)
                        .cookie(refresh))
                .andExpect(status().isForbidden());

        // The rejected request never reached the controller, so the session is still usable.
        assertThat(refresh(refresh).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void logoutRejectedByDisallowedOriginDoesNotRevokeTheSession() throws Exception {
        String email = "logout-origin-" + UUID.randomUUID() + "@example.com";
        register(email);
        Cookie refresh = refreshCookie(login(email, PASSWORD));
        Csrf csrf = csrf();

        mockMvc.perform(post("/api/v1/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .cookie(csrf.cookie(), refresh)
                        .header("X-XSRF-TOKEN", csrf.token())
                        .header(HttpHeaders.ORIGIN, "https://evil.example.com"))
                .andExpect(status().isForbidden());

        assertThat(refresh(refresh).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void loginWithoutCsrfTokenIsRejected() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.ORIGIN, ALLOWED_ORIGIN)
                        .content(loginBody("csrf-" + UUID.randomUUID() + "@example.com", PASSWORD)))
                .andExpect(status().isForbidden());
    }

    @Test
    void oversizedRequestBodyIsRejectedBeforeAuthenticationProcessing() throws Exception {
        String email = "oversized-" + UUID.randomUUID() + "@example.com";
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", PASSWORD);
        body.put("padding", "a".repeat(70_000));

        mockMvc.perform(postJson(
                        "/api/v1/auth/login", objectMapper.writeValueAsString(body), csrf()))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.title").value("Payload Too Large"))
                .andExpect(jsonPath("$.detail").value("Request body exceeds the allowed size"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        // The request never reached the controller, so no login audit record was written.
        Integer audited = jdbcTemplate.queryForObject(
                "select count(*) from audit_events where actor_email = ?", Integer.class, email);
        assertThat(audited).isZero();
    }

    @Test
    void malformedJsonWithinLimitsReturnsInvalidRequest() throws Exception {
        String email = "malformed-" + UUID.randomUUID() + "@example.com";

        mockMvc.perform(postJson("/api/v1/auth/login", "{\"email\":\"" + email + "\",", csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("invalid_request"))
                .andExpect(jsonPath("$.detail").value("Request body is invalid"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, containsString("no-store")));
    }

    @Test
    void excessiveJsonNestingIsRejectedAsInvalidRequest() throws Exception {
        String nested = "[".repeat(65) + "0" + "]".repeat(65);
        String body = "{\"email\":\"nested-" + UUID.randomUUID()
                + "@example.com\",\"password\":\"" + PASSWORD + "\",\"padding\":" + nested + "}";

        mockMvc.perform(postJson("/api/v1/auth/login", body, csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("invalid_request"));
    }

    @Test
    void excessiveJsonStringLengthIsRejectedAsInvalidRequest() throws Exception {
        String body = "{\"email\":\"long-" + UUID.randomUUID()
                + "@example.com\",\"password\":\"" + "a".repeat(16_385) + "\"}";

        mockMvc.perform(postJson("/api/v1/auth/login", body, csrf()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("invalid_request"));
    }

    @Test
    void refreshWithRefreshCookieFromDisallowedOriginIsRejected() throws Exception {
        String email = "origin-" + UUID.randomUUID() + "@example.com";
        register(email);
        Cookie refresh = refreshCookie(login(email, PASSWORD));
        Csrf csrf = csrf();

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .cookie(csrf.cookie(), refresh)
                        .header("X-XSRF-TOKEN", csrf.token())
                        .header(HttpHeaders.ORIGIN, "https://evil.example.com"))
                .andExpect(status().isForbidden());

        // The rejected cross-origin request must not revoke or consume the session.
        assertThat(refresh(refresh).getResponse().getStatus()).isEqualTo(200);
    }

    private MvcResult register(String email) throws Exception {
        return mockMvc.perform(postJson(
                        "/api/v1/auth/register", registrationBody(email, PASSWORD), csrf()))
                .andExpect(status().isAccepted())
                .andReturn();
    }

    private MvcResult login(String email, String password) throws Exception {
        return mockMvc.perform(postJson(
                        "/api/v1/auth/login", loginBody(email, password), csrf()))
                .andExpect(status().isOk())
                .andReturn();
    }

    private MvcResult refresh(Cookie refreshCookie) throws Exception {
        return mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), refreshCookie))
                .andReturn();
    }

    private Csrf csrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        String token = objectMapper.readTree(result.getResponse().getContentAsString())
                .get("token")
                .asText();
        assertThat(cookie).isNotNull();
        return new Csrf(cookie, token);
    }

    private MockHttpServletRequestBuilder postJson(
            String path, String json, Csrf csrf, Cookie... cookies) {
        MockHttpServletRequestBuilder builder = post(path)
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.ORIGIN, ALLOWED_ORIGIN)
                .header("X-XSRF-TOKEN", csrf.token())
                .cookie(csrf.cookie());
        if (json != null && !json.isEmpty()) {
            builder.content(json);
        }
        if (cookies.length > 0) {
            builder.cookie(cookies);
        }
        return builder;
    }

    private String registrationBody(String email, String password) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return objectMapper.writeValueAsString(body);
    }

    private String loginBody(String email, String password) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return objectMapper.writeValueAsString(body);
    }

    private String accessToken(MvcResult result) throws Exception {
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("accessToken")
                .asText();
    }

    private String refreshSetCookie(MvcResult result) {
        return result.getResponse().getHeaders(HttpHeaders.SET_COOKIE).stream()
                .filter(value -> value.startsWith(REFRESH_COOKIE + "="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Refresh cookie was not set"));
    }

    private Cookie refreshCookie(MvcResult result) {
        String header = refreshSetCookie(result);
        int separator = header.indexOf(';');
        String value = header.substring(
                (REFRESH_COOKIE + "=").length(), separator < 0 ? header.length() : separator);
        return new Cookie(REFRESH_COOKIE, value);
    }

    private User createUser(String email, String password, String... roles) {
        User user = userRepository.saveAndFlush(
                new User(email, passwordEncoder.encode(password), "Test User"));
        for (String roleName : roles) {
            Role role = roleRepository.findByName(roleName).orElseThrow();
            userRoleRepository.saveAndFlush(new UserRole(user.getId(), role.getId()));
        }
        return user;
    }

    private String latestLoginFailureCorrelation(String email, String reason) {
        return jdbcTemplate.queryForObject(
                """
                select correlation_id
                  from audit_events
                 where event_type = 'LOGIN_FAILED'
                   and actor_email = ?
                   and details ->> 'reason' = ?
                 order by occurred_at desc
                 limit 1
                """,
                String.class,
                email,
                reason);
    }

    private record Csrf(Cookie cookie, String token) {
    }
}
