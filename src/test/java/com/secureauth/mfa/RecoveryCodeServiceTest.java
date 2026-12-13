package com.secureauth.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.secureauth.config.properties.CryptoProperties;
import com.secureauth.recovery.RecoveryCode;
import com.secureauth.recovery.RecoveryCodeRepository;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class RecoveryCodeServiceTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");

    private RecoveryCodeRepository repository;
    private RecoveryCodeService service;

    @BeforeEach
    void setUp() {
        repository = mock(RecoveryCodeRepository.class);
        service = new RecoveryCodeService(
                repository,
                TotpServiceTest.properties(6, 1),
                new CryptoProperties(
                        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "test-v1",
                        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void generatesFormattedSixtyFourBitCodesAndStoresOnlyHashes() {
        when(repository.save(any(RecoveryCode.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        List<String> codes = service.regenerate(USER);

        assertThat(codes).hasSize(10).allMatch(code -> code.matches("[A-Z2-7]{4}(-[A-Z2-7]{4}){3}"));
        assertThat(codes).doesNotHaveDuplicates();

        ArgumentCaptor<RecoveryCode> captor = ArgumentCaptor.forClass(RecoveryCode.class);
        verify(repository, org.mockito.Mockito.times(10)).save(captor.capture());
        assertThat(captor.getAllValues())
                .allSatisfy(code -> assertThat(code.getCodeHash()).hasSize(32));
        assertThat(captor.getAllValues()).allSatisfy(code -> assertThat(code.getUserId()).isEqualTo(USER));
    }

    @Test
    void storedHashesMatchTheNormalizedFormOfTheDisplayedCodes() {
        when(repository.save(any(RecoveryCode.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        List<String> codes = service.regenerate(USER);

        ArgumentCaptor<RecoveryCode> captor = ArgumentCaptor.forClass(RecoveryCode.class);
        verify(repository, org.mockito.Mockito.times(10)).save(captor.capture());
        List<String> stored = captor.getAllValues().stream()
                .map(code -> java.util.HexFormat.of().formatHex(code.getCodeHash()))
                .toList();

        for (String code : codes) {
            String normalized = RecoveryCodeService.normalize(code).orElseThrow();
            assertThat(stored).contains(
                    java.util.HexFormat.of().formatHex(service.hash(normalized)));
        }
    }

    @Test
    void redeemUsesHashedLookupAndSingleUseUpdate() {
        RecoveryCode stored = mock(RecoveryCode.class);
        UUID storedId = UUID.randomUUID();
        when(stored.getId()).thenReturn(storedId);
        when(repository.findByUserIdAndCodeHash(eq(USER), any(byte[].class)))
                .thenReturn(Optional.of(stored));
        when(repository.markUsed(eq(storedId), any(Instant.class))).thenReturn(1);

        assertThat(service.redeem(USER, "abcd-efgh-ijkl-mnop")).isTrue();
        verify(repository).markUsed(storedId, NOW);
    }

    @Test
    void redeemRejectsCodesThatWereAlreadyUsed() {
        RecoveryCode stored = mock(RecoveryCode.class);
        when(stored.getId()).thenReturn(UUID.randomUUID());
        when(repository.findByUserIdAndCodeHash(eq(USER), any(byte[].class)))
                .thenReturn(Optional.of(stored));
        when(repository.markUsed(any(), any(Instant.class))).thenReturn(0);

        assertThat(service.redeem(USER, "abcd-efgh-ijkl-mnop")).isFalse();
    }

    @Test
    void invalidlyFormattedCodesNeverReachTheRepository() {
        assertThat(service.redeem(USER, "not-a-code")).isFalse();
        assertThat(service.redeem(USER, null)).isFalse();

        verify(repository, never()).findByUserIdAndCodeHash(any(), any());
    }

    @Test
    void normalizationAcceptsCommonFormattingAndRejectsAmbiguousCharacters() {
        assertThat(RecoveryCodeService.normalize(" abcd-efgh ijkl-mnop "))
                .contains("ABCDEFGHIJKLMNOP");
        assertThat(RecoveryCodeService.normalize("ABCD-EFGH-IJKL-MN0P")).isEmpty();
        assertThat(RecoveryCodeService.normalize("ABCD-EFGH-IJKL-MN8P")).isEmpty();
        assertThat(RecoveryCodeService.normalize("too-short")).isEmpty();
    }
}
