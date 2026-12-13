package com.secureauth.mfa;

import static org.assertj.core.api.Assertions.assertThat;

import com.secureauth.config.properties.MfaProperties;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

class TotpServiceTest {

    private static final byte[] RFC_SECRET =
            "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @Test
    void matchesRfc6238Sha1Vectors() {
        TotpService service = new TotpService(properties(8, 1));

        assertThat(service.codeAtStep(RFC_SECRET, stepAt(59))).isEqualTo("94287082");
        assertThat(service.codeAtStep(RFC_SECRET, stepAt(1111111109))).isEqualTo("07081804");
        assertThat(service.codeAtStep(RFC_SECRET, stepAt(1111111111))).isEqualTo("14050471");
        assertThat(service.codeAtStep(RFC_SECRET, stepAt(1234567890))).isEqualTo("89005924");
        assertThat(service.codeAtStep(RFC_SECRET, stepAt(2000000000))).isEqualTo("69279037");
        assertThat(service.codeAtStep(RFC_SECRET, stepAt(20000000000L))).isEqualTo("65353130");
    }

    @Test
    void acceptsCodesInsideTheConfiguredWindow() {
        TotpService service = new TotpService(properties(6, 1));
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        long previous = service.currentStep(now) - 1;

        OptionalLong matched = service.matchStep(
                RFC_SECRET, service.codeAtStep(RFC_SECRET, previous), now);

        assertThat(matched).hasValue(previous);
    }

    @Test
    void rejectsCodesOutsideTheWindow() {
        TotpService service = new TotpService(properties(6, 1));
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        long stale = service.currentStep(now) - 3;

        assertThat(service.matchStep(RFC_SECRET, service.codeAtStep(RFC_SECRET, stale), now))
                .isEmpty();
    }

    @Test
    void rejectsMalformedCodesWithoutLeakingTimingInformation() {
        TotpService service = new TotpService(properties(6, 1));
        Instant now = Instant.parse("2026-06-01T12:00:00Z");

        assertThat(service.matchStep(RFC_SECRET, "", now)).isEmpty();
        assertThat(service.matchStep(RFC_SECRET, "abcdef", now)).isEmpty();
        assertThat(service.matchStep(RFC_SECRET, "12345", now)).isEmpty();
        assertThat(service.matchStep(RFC_SECRET, "1234567", now)).isEmpty();
    }

    @Test
    void generatesUniqueBase32FriendlySecrets() {
        TotpService service = new TotpService(properties(6, 1));

        assertThat(service.generateSecret()).hasSize(20);
        assertThat(service.generateSecret()).isNotEqualTo(service.generateSecret());
    }

    private static long stepAt(long epochSeconds) {
        return epochSeconds / 30;
    }

    static MfaProperties properties(int digits, int window) {
        return new MfaProperties(
                "SecureAuth",
                digits,
                30,
                window,
                Duration.ofMinutes(15),
                Duration.ofMinutes(5),
                5,
                10,
                Duration.ofMinutes(15),
                "sa_mfa",
                false,
                "Strict",
                "/api/v1/auth");
    }
}
