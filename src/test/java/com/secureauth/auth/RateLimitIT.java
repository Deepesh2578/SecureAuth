package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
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
 * Exercises the Redis-backed authentication buckets through the HTTP layer.
 */
@SpringBootTest(properties = {
        "secureauth.rate-limit.register-per-ip.limit=1",
        "secureauth.rate-limit.register-per-ip.window=1h",
        "secureauth.rate-limit.login-per-ip.limit=2",
        "secureauth.rate-limit.login-per-ip.window=1m",
        "secureauth.rate-limit.login-per-account.limit=1",
        "secureauth.rate-limit.login-per-account.window=1m"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class RateLimitIT {

    private static final String PASSWORD = "Correct-Horse-Battery-9";
    private static final String IP_ADDRESS = "127.0.0.1";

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

    @AfterEach
    void clearRedis() {
        redisTemplate.execute((RedisCallback<Object>) connection -> {
            connection.serverCommands().flushAll();
            return null;
        });
    }

    @Test
    void registrationIsLimitedPerIp() throws Exception {
        mockMvc.perform(postJson(
                        "/api/v1/auth/register",
                        body(newEmail(), PASSWORD),
                        csrf()))
                .andExpect(status().isAccepted());

        mockMvc.perform(postJson(
                        "/api/v1/auth/register",
                        body(newEmail(), PASSWORD),
                        csrf()))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER))
                .andExpect(jsonPath("$.code").value("rate_limited"));
    }

    @Test
    void loginIsLimitedPerAccountAndKeysAreHashed() throws Exception {
        String email = newEmail();

        mockMvc.perform(postJson("/api/v1/auth/login", body(email, PASSWORD), csrf()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("invalid_credentials"));

        Set<String> keys = redisTemplate.keys("secureauth:ratelimit:*");
        assertThat(keys)
                .anyMatch(key -> key.startsWith("secureauth:ratelimit:login-account:"))
                .allMatch(key -> !key.contains(email));

        mockMvc.perform(postJson("/api/v1/auth/login", body(email, PASSWORD), csrf()))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER))
                .andExpect(jsonPath("$.code").value("rate_limited"));
    }

    @Test
    void loginIsLimitedPerIpAcrossDifferentAccounts() throws Exception {
        mockMvc.perform(postJson("/api/v1/auth/login", body(newEmail(), PASSWORD), csrf()))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(postJson("/api/v1/auth/login", body(newEmail(), PASSWORD), csrf()))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(postJson("/api/v1/auth/login", body(newEmail(), PASSWORD), csrf()))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value("rate_limited"));

        Set<String> keys = redisTemplate.keys("secureauth:ratelimit:*");
        assertThat(keys).contains("secureauth:ratelimit:login-ip:" + IP_ADDRESS);
    }

    private Csrf csrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        String token = objectMapper.readTree(result.getResponse().getContentAsString())
                .get("token")
                .asText();
        return new Csrf(cookie, token);
    }

    private MockHttpServletRequestBuilder postJson(String path, String json, Csrf csrf) {
        return post(path)
                .contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.ORIGIN, "http://localhost")
                .header("X-XSRF-TOKEN", csrf.token())
                .cookie(csrf.cookie())
                .content(json);
    }

    private String body(String email, String password) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return objectMapper.writeValueAsString(body);
    }

    private static String newEmail() {
        return "limit-" + UUID.randomUUID() + "@example.com";
    }

    private record Csrf(Cookie cookie, String token) {
    }
}
