package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureauth.audit.AuditEvent;
import com.secureauth.audit.AuditEventRepository;
import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.security.revocation.RevocationStore;
import com.secureauth.security.revocation.RevocationStoreUnavailableException;
import com.secureauth.token.RefreshTokenFamily;
import com.secureauth.token.RefreshTokenFamilyRepository;
import com.secureauth.token.RevocationReason;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import jakarta.servlet.http.Cookie;
import java.util.LinkedHashMap;
import java.util.List;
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
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Fault-injects a revocation-store write failure while keeping PostgreSQL real, proving
 * that logout never reports success when access-token revocation was not persisted.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class LogoutRevocationIT {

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

    @MockitoBean
    private RevocationStore revocationStore;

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
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private RefreshTokenFamilyRepository refreshTokenFamilyRepository;

    @Autowired
    private AuditEventRepository auditEventRepository;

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
    void logoutReturns503ClearsCookiesAndKeepsRefreshRevocationWhenRedisWriteFails()
            throws Exception {
        String email = "logout-revocation-" + UUID.randomUUID() + "@example.com";
        User user = createUser(email);
        MvcResult login = login(email);
        String accessToken = objectMapper.readTree(login.getResponse().getContentAsString())
                .get("accessToken")
                .asText();
        UUID sessionId = jwtService.parseAccessToken(accessToken).sessionId();
        Cookie refresh = refreshCookie(login);

        doThrow(new RevocationStoreUnavailableException("redis down"))
                .when(revocationStore)
                .revokeSession(eq(sessionId), any(), eq(RevocationReason.USER_LOGOUT.name()));

        mockMvc.perform(postJson("/api/v1/auth/logout", "", csrf(), refresh)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("revocation_unavailable"))
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "5"))
                .andExpect(cookie().maxAge(REFRESH_COOKIE, 0))
                .andExpect(cookie().maxAge(MFA_COOKIE, 0))
                .andExpect(header().string(
                        HttpHeaders.CACHE_CONTROL, containsString("no-store")));

        // The database revocation still commits, so the refresh session cannot be reused.
        RefreshTokenFamily family = refreshTokenFamilyRepository.findById(sessionId).orElseThrow();
        assertThat(family.getRevokedAt()).isNotNull();
        assertThat(family.getRevocationReason()).isEqualTo(RevocationReason.USER_LOGOUT);

        // A failed access-token revocation must never be audited as a successful logout.
        List<AuditEvent> events = auditEventRepository
                .findByUserIdOrderByOccurredAtDesc(user.getId(), PageRequest.of(0, 50))
                .getContent();
        assertThat(events).noneMatch(event -> AuditEventType.LOGOUT.equals(event.getEventType())
                && event.getOutcome() == AuditOutcome.SUCCESS);
        assertThat(events).anyMatch(event -> AuditEventType.LOGOUT.equals(event.getEventType())
                && event.getOutcome() == AuditOutcome.FAILURE
                && "revocation_unavailable".equals(event.getDetails().get("reason")));

        verify(revocationStore).revokeSession(
                eq(sessionId), any(), eq(RevocationReason.USER_LOGOUT.name()));
    }

    private User createUser(String email) {
        User user = userRepository.saveAndFlush(
                new User(email, passwordEncoder.encode(PASSWORD), "Logout User"));
        Role role = roleRepository.findByName("ROLE_USER").orElseThrow();
        userRoleRepository.saveAndFlush(new UserRole(user.getId(), role.getId()));
        return user;
    }

    private MvcResult login(String email) throws Exception {
        return mockMvc.perform(postJson("/api/v1/auth/login", loginBody(email, PASSWORD), csrf()))
                .andExpect(status().isOk())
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

    private String loginBody(String email, String password) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return objectMapper.writeValueAsString(body);
    }

    private Cookie refreshCookie(MvcResult result) {
        String header = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE).stream()
                .filter(value -> value.startsWith(REFRESH_COOKIE + "="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Refresh cookie was not set"));
        int separator = header.indexOf(';');
        String value = header.substring(
                (REFRESH_COOKIE + "=").length(), separator < 0 ? header.length() : separator);
        return new Cookie(REFRESH_COOKIE, value);
    }

    private record Csrf(Cookie cookie, String token) {
    }
}
