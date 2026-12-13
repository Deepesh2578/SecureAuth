package com.secureauth.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.exception.RegistrationValidationException;
import org.junit.jupiter.api.Test;

class EmailNormalizerTest {

    @Test
    void trimsAndLowerCases() {
        assertThat(EmailNormalizer.normalize("  Alice@Example.COM ")).isEqualTo("alice@example.com");
    }

    @Test
    void preservesPlusAddressingAndSubdomains() {
        assertThat(EmailNormalizer.normalize("User+tag@Mail.Example.CO.UK"))
                .isEqualTo("user+tag@mail.example.co.uk");
    }

    @Test
    void acceptsUnicodeAddresses() {
        assertThat(EmailNormalizer.normalize("Tèst@Example.com")).isEqualTo("tèst@example.com");
    }

    @Test
    void rejectsMalformedAddresses() {
        assertThatThrownBy(() -> EmailNormalizer.normalize(null))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize("   "))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize("no-at-sign.example.com"))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize("user@localhost"))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize("user name@example.com"))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize(".user@example.com"))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize("user..name@example.com"))
                .isInstanceOf(RegistrationValidationException.class);
        assertThatThrownBy(() -> EmailNormalizer.normalize("user@example..com"))
                .isInstanceOf(RegistrationValidationException.class);
    }

    @Test
    void enforcesLengthLimits() {
        String longLocal = "a".repeat(65) + "@example.com";
        assertThatThrownBy(() -> EmailNormalizer.normalize(longLocal))
                .isInstanceOf(RegistrationValidationException.class);

        String longAddress = "a".repeat(250) + "@example.com";
        assertThatThrownBy(() -> EmailNormalizer.normalize(longAddress))
                .isInstanceOf(RegistrationValidationException.class);
    }

    @Test
    void normalizeOptionalReturnsEmptyInsteadOfThrowing() {
        assertThat(EmailNormalizer.normalizeOptional("not-an-email")).isEmpty();
        assertThat(EmailNormalizer.normalizeOptional(null)).isEmpty();
    }
}
