package com.secureauth.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.secureauth.common.ClientRequest;
import com.secureauth.config.properties.MfaProperties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class MfaChallengeServiceTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final ClientRequest CLIENT = new ClientRequest("203.0.113.9", "JUnit", "corr");

    private MfaChallengeRepository repository;
    private MfaChallengeService service;
    private MfaProperties properties;

    @BeforeEach
    void setUp() {
        repository = mock(MfaChallengeRepository.class);
        properties = TotpServiceTest.properties(6, 1);
        service = new MfaChallengeService(repository, properties, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void createsAnOpaqueTicketAndStoresOnlyItsDigest() {
        when(repository.saveAndFlush(any(MfaChallenge.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        IssuedChallenge issued = service.create(USER, MfaChallengePurpose.LOGIN, CLIENT);

        assertThat(issued.ticket()).isNotBlank().doesNotContain("=");
        assertThat(issued.purpose()).isEqualTo(MfaChallengePurpose.LOGIN);
        assertThat(issued.expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(5)));

        ArgumentCaptor<MfaChallenge> captor = ArgumentCaptor.forClass(MfaChallenge.class);
        verify(repository).saveAndFlush(captor.capture());
        MfaChallenge stored = captor.getValue();
        assertThat(stored.getTicketHash()).hasSize(32);
        assertThat(stored.getUserId()).isEqualTo(USER);
        assertThat(stored.getPurpose()).isEqualTo(MfaChallengePurpose.LOGIN);
        assertThat(stored.getExpiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(5)));
        verify(repository).consumeOutstanding(USER, MfaChallengePurpose.LOGIN, NOW);
    }

    @Test
    void findsOnlyUnexpiredChallengesOfTheExpectedPurpose() {
        MfaChallenge usable = new MfaChallenge(
                USER, new byte[32], MfaChallengePurpose.LOGIN, NOW.plusSeconds(60), null, null);
        when(repository.findByTicketHash(any(byte[].class))).thenReturn(Optional.of(usable));

        assertThat(service.findUsable("ticket", NOW)).contains(usable);
        assertThat(service.findUsable("ticket", MfaChallengePurpose.LOGIN, NOW)).contains(usable);
        assertThat(service.findUsable("ticket", MfaChallengePurpose.ENROLL, NOW)).isEmpty();
        assertThat(service.findUsable("ticket", NOW.plusSeconds(61))).isEmpty();
    }

    @Test
    void consumeOnlySucceedsForTheWinningCaller() {
        UUID challengeId = UUID.randomUUID();
        when(repository.consume(challengeId, USER, MfaChallengePurpose.ENROLL, NOW))
                .thenReturn(1, 0);

        assertThat(service.consume(
                        challengeId, USER, MfaChallengePurpose.ENROLL, NOW))
                .isTrue();
        assertThat(service.consume(
                        challengeId, USER, MfaChallengePurpose.ENROLL, NOW))
                .isFalse();
        verify(repository, org.mockito.Mockito.times(2))
                .consume(challengeId, USER, MfaChallengePurpose.ENROLL, NOW);
    }

    @Test
    void failsAttemptsUsingTheConfiguredMaximum() {
        UUID challengeId = UUID.randomUUID();

        service.registerFailedAttempt(challengeId);

        verify(repository).registerAttempt(challengeId, properties.maxAttempts(), NOW);
    }
}
