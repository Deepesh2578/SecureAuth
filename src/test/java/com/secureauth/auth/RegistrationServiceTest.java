package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.common.ClientRequest;
import com.secureauth.config.properties.AuthProperties;
import com.secureauth.exception.RegistrationValidationException;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;

class RegistrationServiceTest {

    private static final ClientRequest CLIENT =
            new ClientRequest("203.0.113.9", "JUnit", "corr-1");

    private UserRepository userRepository;
    private PasswordEncoder passwordEncoder;
    private AuthRateLimitService rateLimitService;
    private AccountRegistrar accountRegistrar;
    private AuditService auditService;
    private RegistrationService service;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        passwordEncoder = mock(PasswordEncoder.class);
        rateLimitService = mock(AuthRateLimitService.class);
        accountRegistrar = mock(AccountRegistrar.class);
        auditService = mock(AuditService.class);
        service = new RegistrationService(
                userRepository,
                passwordEncoder,
                new PasswordPolicy(authProperties()),
                rateLimitService,
                accountRegistrar,
                auditService);
    }

    @Test
    void registersNormalizedEmailAndDefaultRole() {
        when(userRepository.existsByEmailIgnoreCase("alice@example.com")).thenReturn(false);
        when(passwordEncoder.encode("Correct-Horse-9")).thenReturn("bcrypt-hash");
        User created = new User("alice@example.com", "bcrypt-hash", "Alice");
        when(accountRegistrar.create("alice@example.com", "bcrypt-hash", "Alice"))
                .thenReturn(created);

        service.register(
                new RegisterRequest("  Alice@Example.COM ", "Correct-Horse-9", "  Alice  "),
                CLIENT);

        verify(rateLimitService).checkRegistration("203.0.113.9");
        verify(accountRegistrar).create("alice@example.com", "bcrypt-hash", "Alice");
        verify(auditService).record(
                eq(AuditEventType.USER_REGISTERED),
                eq(AuditOutcome.SUCCESS),
                eq(null),
                eq("alice@example.com"),
                eq(CLIENT),
                eq(Map.of("role", "ROLE_USER")));
    }

    @Test
    void duplicateRegistrationIsAcknowledgedWithoutRevealingExistence() {
        when(userRepository.existsByEmailIgnoreCase("alice@example.com")).thenReturn(true);
        when(passwordEncoder.encode(anyString())).thenReturn("bcrypt-hash");

        service.register(
                new RegisterRequest("alice@example.com", "Correct-Horse-9", null), CLIENT);

        verify(accountRegistrar, never()).create(anyString(), anyString(), any());
        verify(passwordEncoder).encode("Correct-Horse-9");
        verify(auditService).record(
                eq(AuditEventType.REGISTRATION_DUPLICATE),
                eq(AuditOutcome.FAILURE),
                eq(null),
                eq("alice@example.com"),
                eq(CLIENT),
                eq(Map.of("reason", "duplicate_email")));
    }

    @Test
    void concurrentUniqueViolationIsTreatedAsDuplicate() {
        when(userRepository.existsByEmailIgnoreCase("alice@example.com")).thenReturn(false);
        when(passwordEncoder.encode("Correct-Horse-9")).thenReturn("bcrypt-hash");
        when(accountRegistrar.create(anyString(), anyString(), any()))
                .thenThrow(new DataIntegrityViolationException("duplicate"));

        service.register(
                new RegisterRequest("alice@example.com", "Correct-Horse-9", null), CLIENT);

        verify(auditService).record(
                eq(AuditEventType.REGISTRATION_DUPLICATE),
                eq(AuditOutcome.FAILURE),
                eq(null),
                eq("alice@example.com"),
                eq(CLIENT),
                eq(Map.of("reason", "duplicate_email")));
    }

    @Test
    void rejectsWeakPasswordBeforePersisting() {
        assertThatThrownBy(() -> service.register(
                new RegisterRequest("alice@example.com", "short", null), CLIENT))
                .isInstanceOf(RegistrationValidationException.class);

        verify(userRepository, never()).existsByEmailIgnoreCase(anyString());
        verify(accountRegistrar, never()).create(anyString(), anyString(), any());
    }

    @Test
    void rejectsControlCharactersInDisplayName() {
        assertThatThrownBy(() -> service.register(
                new RegisterRequest("alice@example.com", "Correct-Horse-9", "Ali\nce"), CLIENT))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("control characters");

        verify(accountRegistrar, never()).create(anyString(), anyString(), any());
    }

    static AuthProperties authProperties() {
        return new AuthProperties(
                Duration.ofDays(30),
                Duration.ofDays(90),
                Duration.ofSeconds(10),
                12,
                12,
                64,
                5,
                Duration.ofMinutes(15),
                "sa_rt",
                false,
                "Strict",
                "/api/v1/auth");
    }
}
