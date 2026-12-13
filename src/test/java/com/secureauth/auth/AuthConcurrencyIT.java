package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureauth.common.ClientRequest;
import com.secureauth.exception.InvalidCredentialsException;
import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import jakarta.servlet.http.Cookie;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Concurrency tests for the unique-email index and the atomic failed-login counter.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Testcontainers
class AuthConcurrencyIT {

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
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private AuthenticationService authenticationService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private UserRoleRepository userRoleRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private StringRedisTemplate redisTemplate;

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    @AfterEach
    void clearRedis() {
        redisTemplate.execute((RedisCallback<Object>) connection -> {
            connection.serverCommands().flushAll();
            return null;
        });
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    void concurrentRegistrationCreatesExactlyOneAccount() throws Exception {
        String email = "race-" + UUID.randomUUID() + "@example.com";
        Csrf csrf = csrf();

        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        Callable<Integer> registration = () -> {
            ready.countDown();
            start.await(5, TimeUnit.SECONDS);
            return mockMvc.perform(post("/api/v1/auth/register")
                            .contentType(MediaType.APPLICATION_JSON)
                            .header(HttpHeaders.ORIGIN, "http://localhost")
                            .header("X-XSRF-TOKEN", csrf.token())
                            .cookie(csrf.cookie())
                            .content(body(email, PASSWORD)))
                    .andReturn()
                    .getResponse()
                    .getStatus();
        };

        try {
            List<Future<Integer>> futures =
                    List.of(executor.submit(registration), executor.submit(registration));
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();

            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> future : futures) {
                statuses.add(future.get(20, TimeUnit.SECONDS));
            }
            assertThat(statuses).containsExactlyInAnyOrder(202, 202);

            User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();
            assertThat(countUsers(email)).isEqualTo(1);
            assertThat(userRoleRepository.findRoleNamesByUserId(user.getId()))
                    .containsExactly("ROLE_USER");
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    void concurrentFailedLoginsNeverLoseAttempts() throws Exception {
        String email = "lock-race-" + UUID.randomUUID() + "@example.com";
        User user = createUser(email);

        int attempts = 10;
        ExecutorService executor = Executors.newFixedThreadPool(attempts);
        CountDownLatch ready = new CountDownLatch(attempts);
        CountDownLatch start = new CountDownLatch(1);
        Callable<Boolean> failedLogin = () -> {
            ready.countDown();
            start.await(5, TimeUnit.SECONDS);
            try {
                authenticationService.login(
                        new LoginRequest(email, "Wrong-Password-9"),
                        new ClientRequest("203.0.113.77", "JUnit", UUID.randomUUID().toString()));
                return false;
            } catch (InvalidCredentialsException ex) {
                return true;
            }
        };

        try {
            List<Future<Boolean>> futures = new ArrayList<>();
            for (int index = 0; index < attempts; index++) {
                futures.add(executor.submit(failedLogin));
            }
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            start.countDown();

            for (Future<Boolean> future : futures) {
                assertThat(future.get(20, TimeUnit.SECONDS)).isTrue();
            }
        } finally {
            executor.shutdownNow();
        }

        User locked = userRepository.findById(user.getId()).orElseThrow();
        assertThat(locked.getFailedLoginAttempts()).isGreaterThanOrEqualTo(5);
        assertThat(locked.getLockedUntil()).isNotNull();

        assertThatThrownBy(() -> authenticationService.login(
                new LoginRequest(email, PASSWORD),
                new ClientRequest("203.0.113.77", "JUnit", "after-lock")))
                .isInstanceOf(InvalidCredentialsException.class);
    }

    private User createUser(String email) {
        User user = userRepository.saveAndFlush(
                new User(email, passwordEncoder.encode(PASSWORD), "Race User"));
        Role role = roleRepository.findByName("ROLE_USER").orElseThrow();
        userRoleRepository.saveAndFlush(new UserRole(user.getId(), role.getId()));
        return user;
    }

    private int countUsers(String email) {
        Integer count = jdbcTemplate.queryForObject(
                "select count(*) from users where lower(email) = lower(?)",
                Integer.class,
                email);
        return count == null ? 0 : count;
    }

    private Csrf csrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/api/v1/auth/csrf"))
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        String token = objectMapper.readTree(result.getResponse().getContentAsString())
                .get("token")
                .asText();
        return new Csrf(cookie, token);
    }

    private String body(String email, String password) throws Exception {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        return objectMapper.writeValueAsString(body);
    }

    private record Csrf(Cookie cookie, String token) {
    }
}
