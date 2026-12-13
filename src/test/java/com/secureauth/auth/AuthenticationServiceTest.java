package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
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
import com.secureauth.exception.InvalidCredentialsException;
import com.secureauth.mfa.IssuedChallenge;
import com.secureauth.mfa.MfaChallengePurpose;
import com.secureauth.mfa.MfaChallengeService;
import com.secureauth.mfa.MfaConfigurationRepository;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.token.IssuedTokens;
import com.secureauth.token.RefreshTokenException;
import com.secureauth.token.RefreshTokenService;
import com.secureauth.user.AccountStatus;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

class AuthenticationServiceTest {

    private static final String EMAIL = "alice@example.com";
    private static final String PASSWORD = "Correct-Horse-9";
    private static final String PASSWORD_HASH = "bcrypt-hash";
    private static final UUID USER_ID = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final ClientRequest CLIENT =
            new ClientRequest("203.0.113.9", "JUnit", "corr-1");

    private UserRepository userRepository;
    private UserRoleRepository userRoleRepository;
    private MfaConfigurationRepository mfaConfigurationRepository;
    private MfaChallengeService mfaChallengeService;
    private PasswordEncoder passwordEncoder;
    private RefreshTokenService refreshTokenService;
    private AuthRateLimitService rateLimitService;
    private AuditService auditService;
    private AuthenticationService service;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        userRoleRepository = mock(UserRoleRepository.class);
        mfaConfigurationRepository = mock(MfaConfigurationRepository.class);
        mfaChallengeService = mock(MfaChallengeService.class);
        passwordEncoder = mock(PasswordEncoder.class);
        refreshTokenService = mock(RefreshTokenService.class);
        rateLimitService = mock(AuthRateLimitService.class);
        auditService = mock(AuditService.class);

        when(passwordEncoder.encode(anyString())).thenReturn("dummy-hash");
        when(userRoleRepository.findRoleNamesByUserId(USER_ID)).thenReturn(List.of("ROLE_USER"));
        when(mfaChallengeService.create(any(), any(), any()))
                .thenAnswer(invocation -> new IssuedChallenge(
                        "challenge-ticket",
                        invocation.getArgument(1),
                        NOW.plus(Duration.ofMinutes(5))));

        service = new AuthenticationService(
                userRepository,
                userRoleRepository,
                mfaConfigurationRepository,
                passwordEncoder,
                authProperties(),
                mfaChallengeService,
                refreshTokenService,
                rateLimitService,
                auditService,
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void unknownAccountUsesGenericFailureAndDummyComparison() {
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login(login("  Alice@Example.COM "), CLIENT))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid email or password");

        verify(rateLimitService).checkLoginIp("203.0.113.9");
        verify(rateLimitService).checkLoginAccount(EMAIL);
        verify(passwordEncoder).matches(PASSWORD, "dummy-hash");
        verify(refreshTokenService, never()).startSession(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyBoolean(),
                anyString(), anyString());
        verify(auditService).record(
                eq(AuditEventType.LOGIN_FAILED),
                eq(AuditOutcome.FAILURE),
                eq(null),
                eq(EMAIL),
                eq(CLIENT),
                anyMap());
    }

    @Test
    void overlongMultibytePasswordUsesSafeDummyComparison() {
        String overlong = "ä".repeat(40);

        assertThatThrownBy(() -> service.login(new LoginRequest(EMAIL, overlong), CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(passwordEncoder).matches("dummy-overlong-password", "dummy-hash");
        verify(passwordEncoder, never()).matches(overlong, "dummy-hash");
        verify(userRepository, never()).findByEmailIgnoreCase(EMAIL);
    }

    @Test
    void successfulLoginStartsPasswordOnlySession() {
        User user = activeUser(null);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);
        when(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(USER_ID)).thenReturn(false);

        IssuedTokens tokens = new IssuedTokens(
                "access-token",
                "refresh-token",
                UUID.randomUUID(),
                NOW.plusSeconds(600),
                NOW.plus(Duration.ofDays(30)),
                false);
        when(refreshTokenService.startSession(USER_ID, false, "203.0.113.9", "JUnit"))
                .thenReturn(tokens);

        LoginResult result = service.login(login(EMAIL), CLIENT);

        assertThat(result.challengeRequired()).isFalse();
        assertThat(result.tokens()).isSameAs(tokens);
        verify(refreshTokenService).startSession(USER_ID, false, "203.0.113.9", "JUnit");
        verify(auditService).record(
                eq(AuditEventType.LOGIN_SUCCEEDED),
                eq(AuditOutcome.SUCCESS),
                eq(USER_ID),
                eq(EMAIL),
                eq(CLIENT),
                anyMap());
    }

    @Test
    void wrongPasswordRegistersFailureAndLocksAtThreshold() {
        User user = activeUser(null);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(false);
        when(userRepository.registerFailedLogin(
                eq(USER_ID), eq(5), eq(NOW.plus(Duration.ofMinutes(15)))))
                .thenReturn(1);
        User lockedUser = activeUser(NOW.plus(Duration.ofMinutes(15)));
        when(userRepository.findById(USER_ID)).thenReturn(Optional.of(lockedUser));

        assertThatThrownBy(() -> service.login(login(EMAIL), CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(userRepository).registerFailedLogin(
                USER_ID, 5, NOW.plus(Duration.ofMinutes(15)));
        verify(refreshTokenService, never()).startSession(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyBoolean(),
                anyString(), anyString());
        verify(auditService).record(
                eq(AuditEventType.ACCOUNT_LOCKED),
                eq(AuditOutcome.FAILURE),
                eq(USER_ID),
                eq(EMAIL),
                eq(CLIENT),
                anyMap());
    }

    @Test
    void lockedAccountDoesNotIncrementFailureCounter() {
        User user = activeUser(NOW.plus(Duration.ofMinutes(10)));
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);

        assertThatThrownBy(() -> service.login(login(EMAIL), CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(userRepository, never()).registerFailedLogin(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyInt(),
                org.mockito.ArgumentMatchers.any());
        verify(refreshTokenService, never()).startSession(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyBoolean(),
                anyString(), anyString());
    }

    @Test
    void expiredLockIsClearedBeforePasswordVerification() {
        User stale = activeUser(NOW.minus(Duration.ofMinutes(1)));
        User unlocked = activeUser(null);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(stale));
        when(userRepository.clearExpiredLock(USER_ID, NOW)).thenReturn(1);
        when(userRepository.findById(USER_ID)).thenReturn(Optional.of(unlocked));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);
        when(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(USER_ID)).thenReturn(false);

        IssuedTokens tokens = new IssuedTokens(
                "access-token",
                "refresh-token",
                UUID.randomUUID(),
                NOW.plusSeconds(600),
                NOW.plus(Duration.ofDays(30)),
                false);
        when(refreshTokenService.startSession(USER_ID, false, "203.0.113.9", "JUnit"))
                .thenReturn(tokens);

        LoginResult result = service.login(login(EMAIL), CLIENT);

        assertThat(result.tokens()).isSameAs(tokens);
        verify(userRepository).clearExpiredLock(USER_ID, NOW);
    }

    @Test
    void administratorWithoutEnrollmentReceivesEnrollmentChallenge() {
        User user = activeUser(null);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);
        when(userRoleRepository.findRoleNamesByUserId(USER_ID))
                .thenReturn(List.of("ROLE_ADMIN", "ROLE_USER"));
        when(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(USER_ID)).thenReturn(false);

        LoginResult result = service.login(login(EMAIL), CLIENT);

        assertThat(result.challengeRequired()).isTrue();
        assertThat(result.challengePurpose()).isEqualTo(MfaChallengePurpose.ENROLL);
        assertThat(result.challengeTicket()).isEqualTo("challenge-ticket");
        verify(mfaChallengeService).create(eq(USER_ID), eq(MfaChallengePurpose.ENROLL), eq(CLIENT));
        verify(refreshTokenService, never()).startSession(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyBoolean(),
                anyString(), anyString());
        verify(userRepository).clearFailedLogins(USER_ID);
    }

    @Test
    void mfaEnrolledAccountReceivesLoginChallenge() {
        User user = activeUser(null);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);
        when(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(USER_ID)).thenReturn(true);

        LoginResult result = service.login(login(EMAIL), CLIENT);

        assertThat(result.challengeRequired()).isTrue();
        assertThat(result.challengePurpose()).isEqualTo(MfaChallengePurpose.LOGIN);
        verify(mfaChallengeService).create(eq(USER_ID), eq(MfaChallengePurpose.LOGIN), eq(CLIENT));
        verify(refreshTokenService, never()).startSession(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyBoolean(),
                anyString(), anyString());
    }

    @Test
    void mfaRequiredFromSessionServiceIssuesEnrollmentChallenge() {
        User user = activeUser(null);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);
        when(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(USER_ID)).thenReturn(false);
        when(refreshTokenService.startSession(USER_ID, false, "203.0.113.9", "JUnit"))
                .thenThrow(new RefreshTokenException(
                        RefreshTokenException.Reason.MFA_REQUIRED, "MFA required"));

        LoginResult result = service.login(login(EMAIL), CLIENT);

        assertThat(result.challengeRequired()).isTrue();
        assertThat(result.challengePurpose()).isEqualTo(MfaChallengePurpose.ENROLL);
        verify(userRepository, never()).recordSuccessfulLogin(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void disabledAccountIsRejectedWithoutCreatingSession() {
        User user = activeUser(null);
        when(user.getStatus()).thenReturn(AccountStatus.DISABLED);
        when(userRepository.findByEmailIgnoreCase(EMAIL)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(PASSWORD, PASSWORD_HASH)).thenReturn(true);

        assertThatThrownBy(() -> service.login(login(EMAIL), CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(refreshTokenService, never()).startSession(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyBoolean(),
                anyString(), anyString());
    }

    @Test
    void passwordBeyondBcryptByteLimitNeverReachesTheDatabase() {
        String oversized = "a".repeat(73);

        assertThatThrownBy(() -> service.login(new LoginRequest(EMAIL, oversized), CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(userRepository, never()).findByEmailIgnoreCase(anyString());
        verify(passwordEncoder).matches("dummy-overlong-password", "dummy-hash");
        verify(passwordEncoder, never()).matches(oversized, "dummy-hash");
    }

    private User activeUser(Instant lockedUntil) {
        User user = mock(User.class);
        when(user.getId()).thenReturn(USER_ID);
        when(user.getEmail()).thenReturn(EMAIL);
        when(user.getPasswordHash()).thenReturn(PASSWORD_HASH);
        when(user.getStatus()).thenReturn(AccountStatus.ACTIVE);
        when(user.getLockedUntil()).thenReturn(lockedUntil);
        return user;
    }

    private static LoginRequest login(String email) {
        return new LoginRequest(email, PASSWORD);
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
