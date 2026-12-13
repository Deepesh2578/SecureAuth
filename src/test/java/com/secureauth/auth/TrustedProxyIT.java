package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@SpringBootTest(properties = {
        "secureauth.security.trusted-proxies=10.0.0.0/8",
        "secureauth.rate-limit.login-per-ip.limit=1",
        "secureauth.rate-limit.login-per-ip.window=1m",
        "secureauth.rate-limit.login-per-account.limit=1000"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class TrustedProxyIT {

    private static final String ALLOWED_ORIGIN = "http://localhost";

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
    private StringRedisTemplate redisTemplate;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @AfterEach
    void clearRedis() {
        redisTemplate.execute((RedisCallback<Object>) connection -> {
            connection.serverCommands().flushAll();
            return null;
        });
    }

    @Test
    void trustedProxyAddressIsUsedForRateLimitsAndAudit() throws Exception {
        String email = uniqueEmail("proxy");
        LoginAttempt attempt = loginAttempt();

        mockMvc.perform(loginRequest("10.0.0.1", "203.0.113.9", attempt, email))
                .andExpect(status().isUnauthorized());

        assertThat(latestLoginFailureIp(email)).isEqualTo("203.0.113.9");

        // A different socket peer with the same forwarded client address must share the
        // same per-IP bucket and hit the configured limit of one.
        mockMvc.perform(loginRequest("10.0.0.2", "203.0.113.9", attempt, email))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void forwardedHeadersFromUntrustedPeerAreIgnored() throws Exception {
        String email = uniqueEmail("untrusted");
        LoginAttempt attempt = loginAttempt();

        mockMvc.perform(loginRequest("198.51.100.10", "203.0.113.9", attempt, email))
                .andExpect(status().isUnauthorized());

        assertThat(latestLoginFailureIp(email)).isEqualTo("198.51.100.10");
    }

    @Test
    void conflictingForwardingHeadersFromTrustedPeerUseSocketPeer() throws Exception {
        String email = uniqueEmail("conflict");
        LoginAttempt attempt = loginAttempt();

        mockMvc.perform(loginRequest("10.0.0.1", "203.0.113.9", attempt, email)
                        .header("Forwarded", "for=203.0.113.99"))
                .andExpect(status().isUnauthorized());

        assertThat(latestLoginFailureIp(email)).isEqualTo("10.0.0.1");
    }

    @Test
    void agreeingForwardingHeadersFromTrustedPeerAreUsed() throws Exception {
        String email = uniqueEmail("agree");
        LoginAttempt attempt = loginAttempt();

        mockMvc.perform(loginRequest("10.0.0.1", "203.0.113.9", attempt, email)
                        .header("Forwarded", "for=203.0.113.9"))
                .andExpect(status().isUnauthorized());

        assertThat(latestLoginFailureIp(email)).isEqualTo("203.0.113.9");
    }

    private LoginAttempt loginAttempt() throws Exception {
        MvcResult csrf = mockMvc.perform(get("/api/v1/auth/csrf")).andReturn();
        Cookie cookie = csrf.getResponse().getCookie("XSRF-TOKEN");
        String token = objectMapper.readTree(csrf.getResponse().getContentAsString())
                .get("token")
                .asText();
        return new LoginAttempt(cookie, token);
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder loginRequest(
            String remoteAddress, String forwardedFor, LoginAttempt attempt, String email) {
        return post("/api/v1/auth/login")
                .with(request -> {
                    request.setRemoteAddr(remoteAddress);
                    return request;
                })
                .cookie(attempt.csrfCookie())
                .header("X-XSRF-TOKEN", attempt.csrfToken())
                .header("Origin", ALLOWED_ORIGIN)
                .header("X-Forwarded-For", forwardedFor)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + email + "\",\"password\":\"bad-password-1\"}");
    }

    private static String uniqueEmail(String prefix) {
        return prefix + "-" + java.util.UUID.randomUUID() + "@example.com";
    }

    private String latestLoginFailureIp(String email) {
        return jdbcTemplate.queryForObject("""
                select ip_address
                  from audit_events
                 where event_type = 'LOGIN_FAILED'
                   and actor_email = ?
                 order by occurred_at desc
                 limit 1
                """, String.class, email);
    }

    private record LoginAttempt(Cookie csrfCookie, String csrfToken) {
    }
}
