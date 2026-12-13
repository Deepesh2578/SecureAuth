package com.secureauth.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureauth.audit.AuditEvent;
import com.secureauth.audit.AuditEventRepository;
import com.secureauth.audit.AuditEventType;
import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.security.jwt.AccessTokenClaims;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.apache.commons.codec.binary.Base32;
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
 * End-to-end Phase 6 coverage: enrollment, login challenges, replay protection,
 * recovery codes, re-authentication, CSRF/Origin enforcement, and concurrency.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class MfaFlowIT {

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
    private AuditEventRepository auditEventRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JwtService jwtService;
    @Autowired
    private TotpService totpService;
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
    void administratorEnrollmentCompletesAndStoresEncryptedSecret() throws Exception {
        String email = uniqueEmail("admin-enroll");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");

        Enrolled enrolled = enroll(admin);

        assertThat(enrolled.recoveryCodes()).hasSize(10);
        assertThat(enrolled.recoveryCodes()).doesNotHaveDuplicates();

        byte[] stored = jdbcTemplate.queryForObject(
                "select secret_ciphertext from mfa_configurations where user_id = ?",
                byte[].class,
                admin.getId());
        byte[] rawSecret = new Base32().decode(enrolled.secret());
        assertThat(stored).isNotNull();
        assertThat(stored.length).isGreaterThan(32);
        assertThat(java.util.HexFormat.of().formatHex(stored))
                .doesNotContain(java.util.HexFormat.of().formatHex(rawSecret))
                .isNotEqualTo(java.util.HexFormat.of().formatHex(
                        enrolled.secret().getBytes(StandardCharsets.US_ASCII)));

        AccessTokenClaims claims = jwtService.parseAccessToken(enrolled.accessToken());
        assertThat(claims.mfaAuthenticated()).isTrue();
        assertThat(claims.roles()).contains("ROLE_ADMIN");

        mockMvc.perform(get("/api/v1/auth/mfa")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enrolled.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.remainingRecoveryCodes").value(10));

        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(admin.getId(), PageRequest.of(0, 20))
                .getContent();
        assertThat(events).extracting(AuditEvent::getEventType)
                .contains(AuditEventType.MFA_ENROLLMENT_STARTED, AuditEventType.MFA_ENROLLED);
        assertThat(events.stream()
                        .filter(event -> AuditEventType.MFA_ENROLLMENT_STARTED.equals(
                                event.getEventType()))
                        .count())
                .isEqualTo(1);
        assertThat(events.stream()
                        .filter(event -> AuditEventType.MFA_ENROLLED.equals(
                                event.getEventType()))
                        .count())
                .isEqualTo(1);

        // Audit details must never contain TOTP secrets, recovery codes, or issued tokens.
        assertThat(events).allSatisfy(event -> {
            String details = String.valueOf(event.getDetails());
            assertThat(details).doesNotContain(enrolled.secret());
            assertThat(enrolled.recoveryCodes()).allSatisfy(
                    recoveryCode -> assertThat(details).doesNotContain(recoveryCode));
            assertThat(details).doesNotContain(enrolled.accessToken());
            assertThat(details).doesNotContain(enrolled.refreshCookie().getValue());
        });
    }

    @Test
    void ordinaryAccessTokenCannotStartOrConfirmEnrollment() throws Exception {
        String email = uniqueEmail("user-stolen-token");
        User user = createUser(email, "ROLE_USER");
        Session session = loginSession(email);

        // An ordinary access token grants ACCESS_TOKEN_AUTHENTICATED, never MFA_ENROLLMENT.
        mockMvc.perform(postJson("/api/v1/auth/mfa/enroll", null, csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isForbidden())
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody("123456"),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isForbidden());

        assertThat(mfaEnabled(user.getId())).isFalse();
        assertThat(recoveryCodeCount(user.getId())).isZero();
        assertThat(auditEventTypes(user)).doesNotContain(AuditEventType.MFA_ENROLLED);
    }

    @Test
    void authenticatedEnrollmentRequiresPasswordStepUpAndRevokesOldSessions() throws Exception {
        String email = uniqueEmail("user-step-up");
        User user = createUser(email, "ROLE_USER");
        Session session = loginSession(email);

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/reauth",
                                objectMapper.writeValueAsString(Map.of(
                                        "password", "Wrong-Password-9")),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));
        assertThat(mfaEnabled(user.getId())).isFalse();

        MvcResult reauth = mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/reauth",
                                objectMapper.writeValueAsString(Map.of("password", PASSWORD)),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isNoContent())
                .andExpect(cookie().exists(MFA_COOKIE))
                .andReturn();
        Cookie challengeCookie = reauth.getResponse().getCookie(MFA_COOKIE);
        assertThat(challengeCookie).isNotNull();

        // The ENROLL challenge must win over the ordinary access token on enrollment.
        MvcResult enrollment = mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll",
                                null,
                                csrf(),
                                challengeCookie)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isOk())
                .andReturn();
        String secret = objectMapper.readTree(enrollment.getResponse().getContentAsString())
                .get("secret")
                .asText();

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(currentCode(secret)),
                                csrf(),
                                challengeCookie)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge(MFA_COOKIE, 0))
                .andExpect(cookie().exists(REFRESH_COOKIE));

        assertThat(mfaEnabled(user.getId())).isTrue();
        assertThat(recoveryCodeCount(user.getId())).isEqualTo(10);
        assertThat(auditEventTypes(user)).contains(AuditEventType.MFA_ENROLLED);

        // Confirmation revokes the session that existed before enrollment.
        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), session.refreshCookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_invalid"));
    }

    @Test
    void csrfTokenSurvivesPasswordStepUpAndBrowserCookieJarCompletesEnrollment() throws Exception {
        String email = uniqueEmail("user-csrf-lifecycle");
        User user = createUser(email, "ROLE_USER");
        Session session = loginSession(email);

        // Browser-managed cookie jar, seeded with the refresh cookie set at login.
        CookieJar jar = new CookieJar();
        jar.put(session.refreshCookie());

        // The SPA fetches and caches exactly one CSRF token for the whole flow.
        MvcResult csrfResult = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        jar.apply(csrfResult);
        String csrfToken = objectMapper.readTree(csrfResult.getResponse().getContentAsString())
                .get("token")
                .asText();
        assertThat(jar.cookie("XSRF-TOKEN")).isNotNull();
        assertThat(jar.cookie("XSRF-TOKEN").getValue()).isEqualTo(csrfToken);

        // Password step-up is an authenticated, stateless request. It must not expire
        // the double-submit CSRF cookie that the SPA is still holding.
        MvcResult reauth = mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll/reauth",
                                objectMapper.writeValueAsString(Map.of("password", PASSWORD)),
                                csrfToken,
                                jar.all())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isNoContent())
                .andReturn();

        assertThat(parsedSetCookies(reauth))
                .as("reauth response must not delete XSRF-TOKEN")
                .noneMatch(cookie -> cookie.name().equals("XSRF-TOKEN") && cookie.deleted());

        jar.apply(reauth);
        assertThat(jar.cookie("XSRF-TOKEN"))
                .as("CSRF cookie survives password step-up")
                .isNotNull();
        assertThat(jar.cookie("XSRF-TOKEN").getValue()).isEqualTo(csrfToken);
        assertThat(jar.cookie(MFA_COOKIE)).as("ENROLL challenge cookie").isNotNull();

        // Enrollment reaches the controller with the same cached CSRF token; no refresh
        // token is fetched between the step-up and this request.
        MvcResult enrollment = mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll", null, csrfToken, jar.all()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secret").isNotEmpty())
                .andReturn();
        jar.apply(enrollment);
        String secret = objectMapper.readTree(enrollment.getResponse().getContentAsString())
                .get("secret")
                .asText();

        // Confirmation completes enrollment against the same token and challenge cookie.
        mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(currentCode(secret)),
                                csrfToken,
                                jar.all()))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge(MFA_COOKIE, 0));

        assertThat(mfaEnabled(user.getId())).isTrue();
        assertThat(recoveryCodeCount(user.getId())).isEqualTo(10);
        assertThat(auditEventTypes(user)).contains(AuditEventType.MFA_ENROLLED);
    }

    @Test
    void enrollmentLifecycleStillRejectsInvalidCsrfForeignOriginAndBadChallenge() throws Exception {
        String email = uniqueEmail("user-csrf-negative");
        User user = createUser(email, "ROLE_USER");
        Session session = loginSession(email);

        CookieJar jar = new CookieJar();
        jar.put(session.refreshCookie());
        MvcResult csrfResult = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        jar.apply(csrfResult);
        String csrfToken = objectMapper.readTree(csrfResult.getResponse().getContentAsString())
                .get("token")
                .asText();

        // A mismatched double-submit token is still rejected before a challenge exists.
        mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll/reauth",
                                objectMapper.writeValueAsString(Map.of("password", PASSWORD)),
                                UUID.randomUUID().toString(),
                                jar.all())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isForbidden())
                .andExpect(cookie().doesNotExist(MFA_COOKIE));
        assertThat(mfaEnabled(user.getId())).isFalse();

        // A valid step-up with the same jar still issues the ENROLL challenge.
        MvcResult reauth = mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll/reauth",
                                objectMapper.writeValueAsString(Map.of("password", PASSWORD)),
                                csrfToken,
                                jar.all())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isNoContent())
                .andReturn();
        jar.apply(reauth);
        assertThat(jar.cookie(MFA_COOKIE)).isNotNull();

        // A foreign Origin is rejected even with a valid token and a valid challenge.
        mockMvc.perform(post("/api/v1/auth/mfa/enroll")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.ORIGIN, "https://evil.example.com")
                        .header("X-XSRF-TOKEN", csrfToken)
                        .cookie(jar.all()))
                .andExpect(status().isForbidden());

        // Bearer credentials alone never satisfy the enrollment authority.
        mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll",
                                null,
                                csrfToken,
                                jar.allExcept(MFA_COOKIE))
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isForbidden());

        // A tampered challenge cannot enroll.
        mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll",
                                null,
                                csrfToken,
                                jar.allExceptWith(
                                        MFA_COOKIE,
                                        new Cookie(
                                                MFA_COOKIE,
                                                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))))
                .andExpect(status().isUnauthorized());

        // The rejected attempts left the valid challenge usable.
        mockMvc.perform(postJsonWithToken(
                                "/api/v1/auth/mfa/enroll", null, csrfToken, jar.all()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secret").isNotEmpty());
    }

    @Test
    void expiredEnrollmentChallengeCannotEnableMfaOrIssueTokens() throws Exception {
        String email = uniqueEmail("user-expired-challenge");
        User user = createUser(email, "ROLE_USER");

        Challenge challenge = enrollmentChallenge(email);
        String secret = startEnrollment(challenge);

        jdbcTemplate.update(
                "update mfa_challenges set expires_at = now() - interval '1 minute'"
                        + " where user_id = ? and consumed_at is null",
                user.getId());

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(currentCode(secret)),
                                csrf(),
                                challenge.cookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        assertThat(mfaEnabled(user.getId())).isFalse();
        assertThat(recoveryCodeCount(user.getId())).isZero();
        assertThat(auditEventTypes(user)).doesNotContain(AuditEventType.MFA_ENROLLED);
    }

    @Test
    void consumedEnrollmentChallengeCannotBeReused() throws Exception {
        String email = uniqueEmail("user-consumed-challenge");
        User user = createUser(email, "ROLE_USER");

        Challenge challenge = enrollmentChallenge(email);
        String secret = startEnrollment(challenge);
        String code = currentCode(secret);

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(code),
                                csrf(),
                                challenge.cookie()))
                .andExpect(status().isOk());

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(code),
                                csrf(),
                                challenge.cookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        assertThat(recoveryCodeCount(user.getId())).isEqualTo(10);
        assertThat(auditEventTypes(user).stream()
                        .filter(AuditEventType.MFA_ENROLLED::equals)
                        .count())
                .isEqualTo(1);
    }

    @Test
    void failedEnrollmentConfirmationPersistsFailuresWithoutEnablingMfaOrAuditingSuccess()
            throws Exception {
        String email = uniqueEmail("user-failed-confirm");
        User user = createUser(email, "ROLE_USER");

        Challenge challenge = enrollmentChallenge(email);
        String secret = startEnrollment(challenge);

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(invalidCode(secret)),
                                csrf(),
                                challenge.cookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("mfa_invalid_code"))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));

        assertThat(mfaEnabled(user.getId())).isFalse();
        assertThat(recoveryCodeCount(user.getId())).isZero();
        assertThat(failedAttempts(user.getId())).isEqualTo(1);
        assertThat(auditEventTypes(user)).doesNotContain(AuditEventType.MFA_ENROLLED);

        // The challenge remains usable, and a correct code still completes enrollment.
        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/confirm",
                                codeBody(currentCode(secret)),
                                csrf(),
                                challenge.cookie()))
                .andExpect(status().isOk());

        assertThat(mfaEnabled(user.getId())).isTrue();
        assertThat(auditEventTypes(user)).contains(AuditEventType.MFA_ENROLLED);
    }

    @Test
    void loginChallengeCannotBeUsedToEnroll() throws Exception {
        String email = uniqueEmail("admin-login-purpose");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        enroll(admin);

        Challenge loginChallenge = loginChallenge(email);
        mockMvc.perform(postJson("/api/v1/auth/mfa/enroll", null, csrf(), loginChallenge.cookie()))
                .andExpect(status().isForbidden());
    }

    @Test
    void mfaLoginRequiresChallengeAndRejectsTotpReplay() throws Exception {
        String email = uniqueEmail("admin-login");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Enrolled enrolled = enroll(admin);

        long step = totpService.currentStep(Instant.now());
        String nextStepCode = totpService.codeAtStep(
                new Base32().decode(enrolled.secret()), step + 1);

        Challenge challenge = loginChallenge(email);
        MvcResult verified = mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/verify",
                        codeBody(nextStepCode),
                        csrf(),
                        challenge.cookie()))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge(MFA_COOKIE, 0))
                .andReturn();

        JsonNode body = objectMapper.readTree(verified.getResponse().getContentAsString());
        assertThat(body.get("mfaAuthenticated").asBoolean()).isTrue();
        AccessTokenClaims claims = jwtService.parseAccessToken(body.get("accessToken").asText());
        assertThat(claims.mfaAuthenticated()).isTrue();
        assertThat(claims.roles()).contains("ROLE_ADMIN");

        Challenge replayChallenge = loginChallenge(email);
        mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/verify",
                        codeBody(nextStepCode),
                        csrf(),
                        replayChallenge.cookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("mfa_invalid_code"))
                .andExpect(cookie().doesNotExist(REFRESH_COOKIE));
    }

    @Test
    void recoveryCodeIsSingleUseAndRevokesOtherSessions() throws Exception {
        String email = uniqueEmail("admin-recovery");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Enrolled enrolled = enroll(admin);
        String recoveryCode = enrolled.recoveryCodes().get(0);

        Challenge challenge = loginChallenge(email);
        MvcResult recovered = mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/recovery",
                        codeBody(recoveryCode),
                        csrf(),
                        challenge.cookie()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode body = objectMapper.readTree(recovered.getResponse().getContentAsString());
        assertThat(body.get("mfaAuthenticated").asBoolean()).isTrue();

        // Reusing the same recovery code with a fresh challenge must fail.
        Challenge replayChallenge = loginChallenge(email);
        mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/recovery",
                        codeBody(recoveryCode),
                        csrf(),
                        replayChallenge.cookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("mfa_invalid_code"));

        // The enrollment session was revoked by the break-glass recovery login.
        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), enrolled.refreshCookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_invalid"));

        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(admin.getId(), PageRequest.of(0, 30))
                .getContent();
        assertThat(events).extracting(AuditEvent::getEventType)
                .contains(AuditEventType.MFA_RECOVERY_CODE_USED);
    }

    @Test
    void regenerateInvalidatesOldRecoveryCodes() throws Exception {
        String email = uniqueEmail("admin-regenerate");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Enrolled enrolled = enroll(admin);

        MvcResult regenerated = mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/recovery-codes/regenerate",
                                reauthBody(enrolled.recoveryCodes().get(0), "recovery"),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enrolled.accessToken()))
                .andExpect(status().isOk())
                .andReturn();
        List<String> replacement = recoveryCodes(regenerated);
        assertThat(replacement).hasSize(10).doesNotContainAnyElementsOf(enrolled.recoveryCodes());

        Challenge staleChallenge = loginChallenge(email);
        mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/recovery",
                        codeBody(enrolled.recoveryCodes().get(1)),
                        csrf(),
                        staleChallenge.cookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("mfa_invalid_code"));

        Challenge freshChallenge = loginChallenge(email);
        mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/recovery",
                        codeBody(replacement.get(0)),
                        csrf(),
                        freshChallenge.cookie()))
                .andExpect(status().isOk());
    }

    @Test
    void disableRequiresPasswordAndFactorAndReenablesEnrollmentRequirement() throws Exception {
        String email = uniqueEmail("admin-disable");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Enrolled enrolled = enroll(admin);
        String recoveryCode = enrolled.recoveryCodes().get(0);

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/disable",
                                objectMapper.writeValueAsString(Map.of(
                                        "password", "Wrong-Password-9",
                                        "code", recoveryCode,
                                        "factor", "recovery")),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enrolled.accessToken()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));
        assertThat(mfaEnabled(admin.getId())).isTrue();

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/disable",
                                reauthBody(recoveryCode, "recovery"),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enrolled.accessToken()))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0))
                .andExpect(cookie().maxAge(MFA_COOKIE, 0));

        assertThat(mfaEnabled(admin.getId())).isFalse();
        mockMvc.perform(postJson("/api/v1/auth/refresh", "", csrf(), enrolled.refreshCookie()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("session_invalid"));

        // Administrators remain forced back into enrollment immediately after disabling.
        mockMvc.perform(postJson(
                        "/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("mfa_enrollment_required"))
                .andExpect(cookie().exists(MFA_COOKIE));

        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(admin.getId(), PageRequest.of(0, 40))
                .getContent();
        assertThat(events).extracting(AuditEvent::getEventType)
                .contains(AuditEventType.MFA_REAUTH_FAILED, AuditEventType.MFA_DISABLED);
    }

    @Test
    void reauthenticationRejectsOverlongMultibytePasswordWithoutServerError() throws Exception {
        String email = uniqueEmail("admin-reauth-long");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Enrolled enrolled = enroll(admin);
        String recoveryCode = enrolled.recoveryCodes().get(0);

        mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/disable",
                                objectMapper.writeValueAsString(Map.of(
                                        "password", "ä".repeat(40),
                                        "code", recoveryCode,
                                        "factor", "recovery")),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enrolled.accessToken()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));

        assertThat(mfaEnabled(admin.getId())).isTrue();
    }

    @Test
    void mfaEndpointsRejectMissingCsrfAndForeignOrigin() throws Exception {
        String email = uniqueEmail("mfa-csrf");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Challenge challenge = loginChallenge(email);

        mockMvc.perform(post("/api/v1/auth/mfa/enroll")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.ORIGIN, ALLOWED_ORIGIN)
                        .cookie(challenge.cookie()))
                .andExpect(status().isForbidden());

        Csrf csrf = csrf();
        mockMvc.perform(post("/api/v1/auth/mfa/enroll")
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.ORIGIN, "https://evil.example.com")
                        .header("X-XSRF-TOKEN", csrf.token())
                        .cookie(csrf.cookie(), challenge.cookie()))
                .andExpect(status().isForbidden());

        // The rejected cross-origin request must leave the challenge usable.
        mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/enroll", null, csrf(), challenge.cookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secret").isNotEmpty())
                .andExpect(jsonPath("$.otpauthUri").value(org.hamcrest.Matchers.containsString("otpauth://totp")))
                .andExpect(jsonPath("$.qrCodePngBase64").isNotEmpty());

        assertThat(admin.getId()).isNotNull();
    }

    @Test
    void challengePrincipalCannotReachSessionEndpoints() throws Exception {
        String email = uniqueEmail("mfa-authority");
        createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Challenge challenge = loginChallenge(email);

        mockMvc.perform(get("/api/v1/auth/me").cookie(challenge.cookie()))
                .andExpect(status().isForbidden());

        mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/verify", codeBody("000000"), csrf(), challenge.cookie()))
                .andExpect(status().isForbidden());
    }

    @Test
    void concurrentEnrollmentConfirmationHasSingleWinner() throws Exception {
        String email = uniqueEmail("admin-concurrent-confirm");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Challenge challenge = loginChallenge(email);
        Csrf csrf = csrf();

        MvcResult enrollment = mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/enroll", null, csrf, challenge.cookie()))
                .andExpect(status().isOk())
                .andReturn();
        String secret = objectMapper.readTree(enrollment.getResponse().getContentAsString())
                .get("secret")
                .asText();
        String code = currentCode(secret);

        List<Integer> statuses = runConcurrently(2, () -> mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/enroll/confirm",
                        codeBody(code),
                        csrf,
                        challenge.cookie()))
                .andReturn()
                .getResponse()
                .getStatus());

        assertThat(statuses).containsOnlyOnce(200);
        assertThat(statuses).filteredOn(status -> status != 200).containsOnly(409);
        assertThat(mfaEnabled(admin.getId())).isTrue();
        assertThat(auditEventTypes(admin).stream()
                        .filter(AuditEventType.MFA_ENROLLED::equals)
                        .count())
                .isEqualTo(1);
    }

    @Test
    void concurrentTotpVerificationHasSingleWinner() throws Exception {
        String email = uniqueEmail("admin-concurrent-verify");
        User admin = createUser(email, "ROLE_USER", "ROLE_ADMIN");
        Enrolled enrolled = enroll(admin);
        long step = totpService.currentStep(Instant.now());
        String code = totpService.codeAtStep(new Base32().decode(enrolled.secret()), step + 1);

        Challenge challenge = loginChallenge(email);
        Csrf csrf = csrf();

        List<Integer> statuses = runConcurrently(2, () -> mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/verify", codeBody(code), csrf, challenge.cookie()))
                .andReturn()
                .getResponse()
                .getStatus());

        assertThat(statuses).containsOnlyOnce(200);
        assertThat(statuses).filteredOn(status -> status != 200).containsOnly(401);
        assertThat(auditEventTypes(admin).stream()
                        .filter(AuditEventType.MFA_VERIFIED::equals)
                        .count())
                .isEqualTo(1);
    }

    private Session loginSession(String email) throws Exception {
        MvcResult result = mockMvc.perform(postJson(
                        "/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
        return new Session(body.get("accessToken").asText(), refreshCookie(result));
    }

    private Challenge enrollmentChallenge(String email) throws Exception {
        Session session = loginSession(email);
        MvcResult reauth = mockMvc.perform(postJson(
                                "/api/v1/auth/mfa/enroll/reauth",
                                objectMapper.writeValueAsString(Map.of("password", PASSWORD)),
                                csrf())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + session.accessToken()))
                .andExpect(status().isNoContent())
                .andReturn();
        Cookie cookie = reauth.getResponse().getCookie(MFA_COOKIE);
        assertThat(cookie).as("ENROLL challenge cookie").isNotNull();
        return new Challenge(cookie);
    }

    private String startEnrollment(Challenge challenge) throws Exception {
        MvcResult enrollment = mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/enroll", null, csrf(), challenge.cookie()))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(enrollment.getResponse().getContentAsString())
                .get("secret")
                .asText();
    }

    private String invalidCode(String secret) {
        byte[] raw = new Base32().decode(secret);
        long step = totpService.currentStep(Instant.now());
        Set<String> accepted = new HashSet<>();
        for (long offset = -2; offset <= 2; offset++) {
            accepted.add(totpService.codeAtStep(raw, step + offset));
        }
        for (int candidate = 0; candidate < 1_000_000; candidate++) {
            String code = String.format("%06d", candidate);
            if (!accepted.contains(code)) {
                return code;
            }
        }
        throw new AssertionError("Unable to find an invalid TOTP code");
    }

    private long recoveryCodeCount(UUID userId) {
        Long count = jdbcTemplate.queryForObject(
                "select count(*) from recovery_codes where user_id = ?", Long.class, userId);
        return count == null ? 0 : count;
    }

    private int failedAttempts(UUID userId) {
        Integer attempts = jdbcTemplate.queryForObject(
                "select failed_attempts from mfa_configurations where user_id = ?",
                Integer.class,
                userId);
        return attempts == null ? 0 : attempts;
    }

    private List<String> auditEventTypes(User user) {
        return auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(user.getId(), PageRequest.of(0, 50))
                .getContent()
                .stream()
                .map(AuditEvent::getEventType)
                .toList();
    }

    private Enrolled enroll(User user) throws Exception {
        Challenge challenge = loginChallenge(user.getEmail());
        Csrf csrf = csrf();

        MvcResult enrollment = mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/enroll", null, csrf, challenge.cookie()))
                .andExpect(status().isOk())
                .andReturn();
        String secret = objectMapper.readTree(enrollment.getResponse().getContentAsString())
                .get("secret")
                .asText();

        MvcResult confirmation = mockMvc.perform(postJson(
                        "/api/v1/auth/mfa/enroll/confirm",
                        codeBody(currentCode(secret)),
                        csrf,
                        challenge.cookie()))
                .andExpect(status().isOk())
                .andExpect(cookie().maxAge(MFA_COOKIE, 0))
                .andReturn();

        JsonNode body = objectMapper.readTree(confirmation.getResponse().getContentAsString());
        return new Enrolled(
                secret,
                recoveryCodes(confirmation),
                body.get("tokens").get("accessToken").asText(),
                refreshCookie(confirmation));
    }

    private Challenge loginChallenge(String email) throws Exception {
        MvcResult result = mockMvc.perform(postJson(
                        "/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isForbidden())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie(MFA_COOKIE);
        assertThat(cookie).as("MFA challenge cookie").isNotNull();
        return new Challenge(cookie);
    }

    private String currentCode(String secret) {
        byte[] raw = new Base32().decode(secret);
        return totpService.codeAtStep(raw, totpService.currentStep(Instant.now()));
    }

    private boolean mfaEnabled(UUID userId) {
        List<Boolean> rows = jdbcTemplate.queryForList(
                "select enabled from mfa_configurations where user_id = ?", Boolean.class, userId);
        return !rows.isEmpty() && Boolean.TRUE.equals(rows.get(0));
    }

    private List<String> recoveryCodes(MvcResult result) throws Exception {
        JsonNode node = objectMapper.readTree(result.getResponse().getContentAsString())
                .get("recoveryCodes");
        List<String> codes = new ArrayList<>();
        node.forEach(value -> codes.add(value.asText()));
        return codes;
    }

    private Cookie refreshCookie(MvcResult result) {
        String header = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE).stream()
                .filter(value -> value.startsWith(REFRESH_COOKIE + "="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Refresh cookie was not set"));
        int separator = header.indexOf(';');
        String value = header.substring(
                (REFRESH_COOKIE + "=").length(),
                separator < 0 ? header.length() : separator);
        return new Cookie(REFRESH_COOKIE, value);
    }

    private User createUser(String email, String... roles) {
        User user = userRepository.saveAndFlush(
                new User(email, passwordEncoder.encode(PASSWORD), "Test User"));
        for (String roleName : roles) {
            Role role = roleRepository.findByName(roleName).orElseThrow();
            userRoleRepository.saveAndFlush(new UserRole(user.getId(), role.getId()));
        }
        return user;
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

    private MockHttpServletRequestBuilder postJsonWithToken(
            String path, String json, String csrfToken, Cookie... cookies) {
        MockHttpServletRequestBuilder builder = post(path)
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.ORIGIN, ALLOWED_ORIGIN)
                .header("X-XSRF-TOKEN", csrfToken)
                .cookie(cookies);
        if (json != null && !json.isEmpty()) {
            builder.content(json);
        }
        return builder;
    }

    private static List<ParsedSetCookie> parsedSetCookies(MvcResult result) {
        List<ParsedSetCookie> parsed = new ArrayList<>();
        for (String header : result.getResponse().getHeaders(HttpHeaders.SET_COOKIE)) {
            String[] parts = header.split(";");
            int separator = parts[0].indexOf('=');
            if (separator < 0) {
                continue;
            }
            String name = parts[0].substring(0, separator).trim();
            String value = parts[0].substring(separator + 1).trim();
            boolean deleted = false;
            for (int i = 1; i < parts.length; i++) {
                String attribute = parts[i].trim();
                if (attribute.regionMatches(true, 0, "Max-Age=", 0, 8)) {
                    deleted = Integer.parseInt(attribute.substring(8).trim()) == 0;
                } else if (attribute.regionMatches(true, 0, "Expires=", 0, 8)
                        && attribute.contains("1970")) {
                    deleted = true;
                }
            }
            parsed.add(new ParsedSetCookie(name, value, deleted));
        }
        return parsed;
    }

    private String codeBody(String code) throws Exception {
        return objectMapper.writeValueAsString(Map.of("code", code));
    }

    private String reauthBody(String code, String factor) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("password", PASSWORD);
        body.put("code", code);
        body.put("factor", factor);
        return objectMapper.writeValueAsString(body);
    }

    private String loginBody(String email, String password) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return objectMapper.writeValueAsString(body);
    }

    private static String uniqueEmail(String prefix) {
        return prefix + "-" + UUID.randomUUID() + "@example.com";
    }

    private static List<Integer> runConcurrently(int copies, ThrowingSupplier<Integer> action)
            throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(copies);
        CountDownLatch ready = new CountDownLatch(copies);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<Integer>> futures = new ArrayList<>();
            for (int i = 0; i < copies; i++) {
                futures.add(executor.submit(() -> {
                    ready.countDown();
                    start.await();
                    return action.get();
                }));
            }
            ready.await();
            start.countDown();
            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> future : futures) {
                statuses.add(future.get());
            }
            return statuses;
        } finally {
            executor.shutdownNow();
        }
    }

    @FunctionalInterface
    private interface ThrowingSupplier<T> {
        T get() throws Exception;
    }

    private record Challenge(Cookie cookie) {
    }

    private record Session(String accessToken, Cookie refreshCookie) {
    }

    private record Enrolled(
            String secret, List<String> recoveryCodes, String accessToken, Cookie refreshCookie) {
    }

    private record Csrf(Cookie cookie, String token) {
    }

    private record ParsedSetCookie(String name, String value, boolean deleted) {
    }

    /** Minimal browser-style cookie jar driven entirely by Set-Cookie response headers. */
    private static final class CookieJar {

        private final Map<String, Cookie> cookies = new LinkedHashMap<>();

        void put(Cookie cookie) {
            cookies.put(cookie.getName(), cookie);
        }

        void apply(MvcResult result) {
            for (ParsedSetCookie parsed : parsedSetCookies(result)) {
                if (parsed.deleted()) {
                    cookies.remove(parsed.name());
                } else {
                    Cookie cookie = new Cookie(parsed.name(), parsed.value());
                    cookie.setPath("/");
                    cookies.put(parsed.name(), cookie);
                }
            }
        }

        Cookie cookie(String name) {
            return cookies.get(name);
        }

        Cookie[] all() {
            return cookies.values().toArray(Cookie[]::new);
        }

        Cookie[] allExcept(String name) {
            return cookies.values().stream()
                    .filter(cookie -> !cookie.getName().equals(name))
                    .toArray(Cookie[]::new);
        }

        Cookie[] allExceptWith(String name, Cookie... extra) {
            List<Cookie> selected = new ArrayList<>();
            for (Cookie cookie : cookies.values()) {
                if (!cookie.getName().equals(name)) {
                    selected.add(cookie);
                }
            }
            selected.addAll(List.of(extra));
            return selected.toArray(Cookie[]::new);
        }
    }
}
