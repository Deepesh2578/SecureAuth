package com.secureauth.mfa;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.CryptoProperties;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class TotpSecretCipherTest {

    private static final UUID USER = UUID.fromString("11111111-2222-3333-4444-555555555555");
    private static final UUID OTHER = UUID.fromString("99999999-8888-7777-6666-555555555555");
    private static final byte[] SECRET =
            "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    private final TotpSecretCipher cipher = new TotpSecretCipher(cryptoProperties());

    @Test
    void roundTripsSecretForTheOwningUser() {
        byte[] encrypted = cipher.encrypt(USER, SECRET);

        assertThat(encrypted).hasSizeGreaterThan(SECRET.length);
        assertThat(containsSequence(encrypted, SECRET)).isFalse();
        assertThat(cipher.decrypt(USER, "test-v1", encrypted)).isEqualTo(SECRET);
    }

    @Test
    void usesAFreshIvForEveryEncryption() {
        byte[] first = cipher.encrypt(USER, SECRET);
        byte[] second = cipher.encrypt(USER, SECRET);

        assertThat(first).isNotEqualTo(second);
        assertThat(cipher.decrypt(USER, "test-v1", first)).isEqualTo(SECRET);
        assertThat(cipher.decrypt(USER, "test-v1", second)).isEqualTo(SECRET);
    }

    @Test
    void rejectsCiphertextMovedToAnotherUser() {
        byte[] encrypted = cipher.encrypt(USER, SECRET);

        assertThatThrownBy(() -> cipher.decrypt(OTHER, "test-v1", encrypted))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsTamperedCiphertext() {
        byte[] encrypted = cipher.encrypt(USER, SECRET);
        encrypted[encrypted.length - 1] ^= 0x01;

        assertThatThrownBy(() -> cipher.decrypt(USER, "test-v1", encrypted))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rejectsUnknownKeyId() {
        byte[] encrypted = cipher.encrypt(USER, SECRET);

        assertThatThrownBy(() -> cipher.decrypt(USER, "other-key", encrypted))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unknown key id");
    }

    private static boolean containsSequence(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static CryptoProperties cryptoProperties() {
        return new CryptoProperties(
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "test-v1",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=");
    }
}
