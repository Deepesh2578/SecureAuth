package com.secureauth.mfa;

import com.bastiaanjansen.otp.HMACAlgorithm;
import com.bastiaanjansen.otp.TOTPGenerator;
import com.secureauth.config.properties.MfaProperties;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.OptionalLong;
import org.springframework.stereotype.Component;

/**
 * TOTP generation and verification.
 *
 * <p>Verification is constant-time across every candidate time-step in the configured
 * clock window. The matched step is returned so callers can enforce monotonic replay
 * protection atomically.</p>
 */
@Component
public class TotpService {

    private static final int SECRET_BYTES = 20;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final MfaProperties properties;

    public TotpService(MfaProperties properties) {
        this.properties = properties;
    }

    public byte[] generateSecret() {
        byte[] secret = new byte[SECRET_BYTES];
        RANDOM.nextBytes(secret);
        return secret;
    }

    public String provisioningUri(byte[] secret, String accountName) {
        try {
            return generator(secret).getURI(properties.issuer(), accountName).toString();
        } catch (java.net.URISyntaxException ex) {
            throw new IllegalStateException("Unable to build TOTP provisioning URI", ex);
        }
    }

    public long currentStep(Instant instant) {
        return Math.floorDiv(instant.getEpochSecond(), (long) properties.periodSeconds());
    }

    /**
     * Returns the highest matching time-step, or empty when the code is not valid for any
     * step in {@code [current - window, current + window]}.
     */
    public OptionalLong matchStep(byte[] secret, String code, Instant now) {
        if (code == null || code.isBlank()) {
            return OptionalLong.empty();
        }
        String candidate = code.strip();
        if (candidate.length() != properties.digits() || !isDigits(candidate)) {
            return OptionalLong.empty();
        }

        TOTPGenerator generator = generator(secret);
        long current = currentStep(now);
        long matched = Long.MIN_VALUE;
        for (long step = current - properties.window(); step <= current + properties.window(); step++) {
            if (step < 0) {
                continue;
            }
            String expected = codeAtStep(generator, step);
            if (constantTimeEquals(expected, candidate) && step > matched) {
                matched = step;
            }
        }
        return matched == Long.MIN_VALUE ? OptionalLong.empty() : OptionalLong.of(matched);
    }

    public String codeAtStep(byte[] secret, long step) {
        return codeAtStep(generator(secret), step);
    }

    private String codeAtStep(TOTPGenerator generator, long step) {
        // at(0) is rejected by otp-java; epoch second 1 still floors to counter zero.
        return generator.at(Math.max(1L, step * properties.periodSeconds()));
    }

    private TOTPGenerator generator(byte[] secret) {
        // otp-java treats the builder bytes as Base32 text and decodes them internally.
        byte[] encoded = com.secureauth.common.Base32.encode(secret)
                .getBytes(StandardCharsets.US_ASCII);
        return new TOTPGenerator.Builder(encoded)
                .withHOTPGenerator(builder -> builder
                        .withPasswordLength(properties.digits())
                        .withAlgorithm(HMACAlgorithm.SHA1))
                .withPeriod(Duration.ofSeconds(properties.periodSeconds()))
                .build();
    }

    private static boolean isDigits(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean constantTimeEquals(String expected, String supplied) {
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.US_ASCII),
                supplied.getBytes(StandardCharsets.US_ASCII));
    }
}
