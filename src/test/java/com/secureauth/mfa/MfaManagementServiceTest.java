package com.secureauth.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.auth.AuthRateLimitService;
import com.secureauth.common.ClientRequest;
import com.secureauth.config.properties.MfaProperties;
import com.secureauth.exception.InvalidCredentialsException;
import com.secureauth.exception.MfaAlreadyEnabledException;
import com.secureauth.exception.MfaChallengeInvalidException;
import com.secureauth.exception.MfaVerificationException;
import com.secureauth.token.IssuedTokens;
import com.secureauth.token.RefreshTokenService;
import com.secureauth.token.RevocationReason;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.security.crypto.password.PasswordEncoder;

class MfaManagementServiceTest {

    private static final UUID USER_ID = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final UUID CHALLENGE_ID =
            UUID.fromString("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    private static final String EMAIL = "alice@example.com";
    private static final String PASSWORD = "Correct-Horse-Battery-9";
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final ClientRequest CLIENT =
            new ClientRequest("203.0.113.9", "JUnit", "corr-1");

    private UserRepository userRepository;
    private MfaConfigurationRepository configurationRepository;
    private MfaChallengeService challengeService;
    private TotpSecretCipher secretCipher;
    private TotpService totpService;
    private RecoveryCodeService recoveryCodeService;
    private RefreshTokenService refreshTokenService;
    private AuthRateLimitService rateLimitService;
    private PasswordEncoder passwordEncoder;
    private AuditService auditService;
    private MfaProperties properties;
    private MfaManagementService service;
    private User user;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        configurationRepository = mock(MfaConfigurationRepository.class);
        challengeService = mock(MfaChallengeService.class);
        secretCipher = mock(TotpSecretCipher.class);
        totpService = mock(TotpService.class);
        recoveryCodeService = mock(RecoveryCodeService.class);
        refreshTokenService = mock(RefreshTokenService.class);
        rateLimitService = mock(AuthRateLimitService.class);
        passwordEncoder = mock(PasswordEncoder.class);
        auditService = mock(AuditService.class);
        properties = mock(MfaProperties.class);

        service = new MfaManagementService(
                userRepository,
                configurationRepository,
                challengeService,
                secretCipher,
                totpService,
                recoveryCodeService,
                mock(QrCodeRenderer.class),
                refreshTokenService,
                rateLimitService,
                passwordEncoder,
                auditService,
                properties,
                Clock.fixed(NOW, ZoneOffset.UTC));

        user = new User(EMAIL, "bcrypt-hash", "Alice");
        when(userRepository.findById(USER_ID)).thenReturn(Optional.of(user));
        when(properties.maxAttempts()).thenReturn(5);
        when(properties.lockDuration()).thenReturn(Duration.ofMinutes(15));
    }

    @Test
    void recoveryVerificationAppliesPerTicketRateLimit() {
        when(challengeService.findUsable(anyString(), eq(MfaChallengePurpose.LOGIN), any()))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.verifyRecovery("ticket-1", "code", CLIENT))
                .isInstanceOf(MfaChallengeInvalidException.class);

        verify(rateLimitService).checkMfaChallengeIp("203.0.113.9");
        verify(rateLimitService).checkMfaVerifyTicket("ticket-1");
    }

    @Test
    void reauthenticationRejectsOverlongMultibytePasswordWithoutBcryptCall() {
        MfaConfiguration configuration = mock(MfaConfiguration.class);
        when(configurationRepository.findByUserIdForUpdate(USER_ID))
                .thenReturn(Optional.of(configuration));
        when(configuration.isEnabled()).thenReturn(true);

        assertThatThrownBy(() -> service.disable(
                        USER_ID, "ä".repeat(40), MfaFactor.TOTP, "123456", CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(passwordEncoder, never()).matches(anyString(), anyString());
        verify(auditService).record(
                eq(AuditEventType.MFA_REAUTH_FAILED),
                eq(AuditOutcome.FAILURE),
                any(),
                eq(EMAIL),
                eq(CLIENT),
                anyMap());
    }

    @Test
    void reauthenticationForEnrollmentRejectsInvalidPasswordWithoutIssuingChallenge() {
        when(passwordEncoder.matches("wrong-password", user.getPasswordHash())).thenReturn(false);

        assertThatThrownBy(() -> service.reauthenticateForEnrollment(
                        USER_ID, "wrong-password", CLIENT))
                .isInstanceOf(InvalidCredentialsException.class);

        verify(challengeService, never()).create(any(), any(), any());
        verify(auditService).record(
                eq(AuditEventType.MFA_REAUTH_FAILED),
                eq(AuditOutcome.FAILURE),
                any(),
                eq(EMAIL),
                eq(CLIENT),
                anyMap());
    }

    @Test
    void reauthenticationForEnrollmentIssuesAnEnrollChallengeAfterPasswordVerification() {
        when(passwordEncoder.matches(PASSWORD, user.getPasswordHash())).thenReturn(true);
        when(configurationRepository.findByUserId(USER_ID)).thenReturn(Optional.empty());
        IssuedChallenge issued = new IssuedChallenge(
                "ticket", MfaChallengePurpose.ENROLL, NOW.plusSeconds(300));
        when(challengeService.create(USER_ID, MfaChallengePurpose.ENROLL, CLIENT))
                .thenReturn(issued);

        assertThat(service.reauthenticateForEnrollment(USER_ID, PASSWORD, CLIENT))
                .isEqualTo(issued);

        verify(challengeService).create(USER_ID, MfaChallengePurpose.ENROLL, CLIENT);
    }

    @Test
    void reauthenticationForEnrollmentRejectsAlreadyEnabledMfa() {
        when(passwordEncoder.matches(PASSWORD, user.getPasswordHash())).thenReturn(true);
        MfaConfiguration configuration = mock(MfaConfiguration.class);
        when(configuration.isEnabled()).thenReturn(true);
        when(configurationRepository.findByUserId(USER_ID))
                .thenReturn(Optional.of(configuration));

        assertThatThrownBy(() -> service.reauthenticateForEnrollment(
                        USER_ID, PASSWORD, CLIENT))
                .isInstanceOf(MfaAlreadyEnabledException.class);

        verify(challengeService, never()).create(any(), any(), any());
    }

    @Test
    void confirmRejectsMissingEnrollmentChallengeBeforeChangingState() {
        assertThatThrownBy(() -> service.confirm(USER_ID, null, "123456", CLIENT))
                .isInstanceOf(MfaChallengeInvalidException.class);

        verifyNoInteractions(
                configurationRepository, challengeService, recoveryCodeService, refreshTokenService);
    }

    @Test
    void confirmDoesNotEnableMfaWhenEnrollmentChallengeConsumptionFails() {
        MfaConfiguration configuration = pendingConfiguration();
        when(configurationRepository.findByUserIdForUpdate(USER_ID))
                .thenReturn(Optional.of(configuration));
        when(secretCipher.decrypt(eq(USER_ID), eq("test-v1"), any()))
                .thenReturn(new byte[20]);
        when(totpService.matchStep(any(), eq("123456"), eq(NOW)))
                .thenReturn(OptionalLong.of(42L));
        when(challengeService.consume(
                        CHALLENGE_ID, USER_ID, MfaChallengePurpose.ENROLL, NOW))
                .thenReturn(false);

        assertThatThrownBy(() -> service.confirm(USER_ID, CHALLENGE_ID, "123456", CLIENT))
                .isInstanceOf(MfaChallengeInvalidException.class);

        verify(configurationRepository, never()).confirmIfPending(any(), any(), anyLong());
        verify(recoveryCodeService, never()).regenerate(any());
        verify(refreshTokenService, never()).revokeAllSessions(any(), any());
        verify(refreshTokenService, never()).startSession(any(), anyBoolean(), any(), any());
    }

    @Test
    void confirmConsumesChallengeBeforeEnablingMfaAndIssuingTokens() {
        MfaConfiguration configuration = pendingConfiguration();
        when(configurationRepository.findByUserIdForUpdate(USER_ID))
                .thenReturn(Optional.of(configuration));
        when(secretCipher.decrypt(eq(USER_ID), eq("test-v1"), any()))
                .thenReturn(new byte[20]);
        when(totpService.matchStep(any(), eq("123456"), eq(NOW)))
                .thenReturn(OptionalLong.of(42L));
        when(challengeService.consume(
                        CHALLENGE_ID, USER_ID, MfaChallengePurpose.ENROLL, NOW))
                .thenReturn(true);
        when(configurationRepository.confirmIfPending(USER_ID, NOW, 42L)).thenReturn(1);
        when(recoveryCodeService.regenerate(USER_ID)).thenReturn(List.of("CODE-1"));
        IssuedTokens tokens = mock(IssuedTokens.class);
        when(refreshTokenService.startSession(
                        USER_ID, true, CLIENT.ipAddress(), CLIENT.userAgent()))
                .thenReturn(tokens);

        MfaConfirmation confirmation =
                service.confirm(USER_ID, CHALLENGE_ID, "123456", CLIENT);

        assertThat(confirmation.tokens()).isSameAs(tokens);
        assertThat(confirmation.recoveryCodes()).containsExactly("CODE-1");

        InOrder inOrder = inOrder(
                challengeService, configurationRepository, recoveryCodeService, refreshTokenService);
        inOrder.verify(challengeService)
                .consume(CHALLENGE_ID, USER_ID, MfaChallengePurpose.ENROLL, NOW);
        inOrder.verify(configurationRepository).confirmIfPending(USER_ID, NOW, 42L);
        inOrder.verify(recoveryCodeService).regenerate(USER_ID);
        inOrder.verify(refreshTokenService)
                .revokeAllSessions(USER_ID, RevocationReason.MFA_ENROLLED);
        inOrder.verify(refreshTokenService)
                .startSession(USER_ID, true, CLIENT.ipAddress(), CLIENT.userAgent());
    }

    @Test
    void confirmDoesNotChangeSecurityStateWhenEnablementLosesRace() {
        MfaConfiguration configuration = pendingConfiguration();
        when(configurationRepository.findByUserIdForUpdate(USER_ID))
                .thenReturn(Optional.of(configuration));
        when(secretCipher.decrypt(eq(USER_ID), eq("test-v1"), any()))
                .thenReturn(new byte[20]);
        when(totpService.matchStep(any(), eq("123456"), eq(NOW)))
                .thenReturn(OptionalLong.of(42L));
        when(challengeService.consume(
                        CHALLENGE_ID, USER_ID, MfaChallengePurpose.ENROLL, NOW))
                .thenReturn(true);
        when(configurationRepository.confirmIfPending(USER_ID, NOW, 42L)).thenReturn(0);

        assertThatThrownBy(() -> service.confirm(USER_ID, CHALLENGE_ID, "123456", CLIENT))
                .isInstanceOf(MfaChallengeInvalidException.class);

        verify(recoveryCodeService, never()).regenerate(any());
        verify(refreshTokenService, never()).revokeAllSessions(any(), any());
        verify(refreshTokenService, never()).startSession(any(), anyBoolean(), any(), any());
    }

    @Test
    void invalidTotpPersistsFailureCountersAndDoesNotConsumeChallenge() {
        MfaConfiguration configuration = pendingConfiguration();
        when(configurationRepository.findByUserIdForUpdate(USER_ID))
                .thenReturn(Optional.of(configuration));
        when(secretCipher.decrypt(eq(USER_ID), eq("test-v1"), any()))
                .thenReturn(new byte[20]);
        when(totpService.matchStep(any(), eq("abcdef"), eq(NOW)))
                .thenReturn(OptionalLong.empty());

        assertThatThrownBy(() -> service.confirm(USER_ID, CHALLENGE_ID, "abcdef", CLIENT))
                .isInstanceOf(MfaVerificationException.class);

        verify(configurationRepository).registerFailedAttempt(
                eq(USER_ID), eq(5), any(), eq(NOW));
        verify(challengeService).registerFailedAttempt(CHALLENGE_ID);
        verify(challengeService, never()).consume(any(), any(), any(), any());
        verify(configurationRepository, never()).confirmIfPending(any(), any(), anyLong());
        verify(recoveryCodeService, never()).regenerate(any());
        verify(refreshTokenService, never()).startSession(any(), anyBoolean(), any(), any());
    }

    private MfaConfiguration pendingConfiguration() {
        MfaConfiguration configuration =
                new MfaConfiguration(USER_ID, new byte[] {1, 2, 3}, "test-v1");
        configuration.setPendingExpiresAt(NOW.plusSeconds(600));
        return configuration;
    }
}
