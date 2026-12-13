package com.secureauth.auth;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.AuthProperties;
import com.secureauth.exception.RegistrationValidationException;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class PasswordPolicyTest {

    private final PasswordPolicy policy = new PasswordPolicy(new AuthProperties(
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
            "/api/v1/auth"));

    @Test
    void acceptsCompliantPasswords() {
        assertThatCode(() -> policy.validate("Correct-Horse-Battery-9", "user@example.com"))
                .doesNotThrowAnyException();
        assertThatCode(() -> policy.validate("a1".repeat(32), "user@example.com"))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsShortPasswords() {
        assertThatThrownBy(() -> policy.validate("Short1", "user@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("between 12 and 64");
    }

    @Test
    void rejectsLongPasswords() {
        assertThatThrownBy(() -> policy.validate("a".repeat(64) + "1", "user@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("between 12 and 64");
    }

    @Test
    void rejectsPasswordsWithoutLetterOrDigit() {
        assertThatThrownBy(() -> policy.validate("abcdefghijkl", "user@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("letter and one digit");
        assertThatThrownBy(() -> policy.validate("123456789012", "user@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("letter and one digit");
    }

    @Test
    void rejectsControlCharacters() {
        assertThatThrownBy(() -> policy.validate("Abcdefghij1\n", "user@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("control characters");
    }

    @Test
    void rejectsPasswordsExceedingBcryptByteLimit() {
        String emojiPassword = "😀".repeat(19) + "a1";
        assertThatThrownBy(() -> policy.validate(emojiPassword, "user@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("too long");
    }

    @Test
    void rejectsPasswordEqualToEmail() {
        assertThatThrownBy(() -> policy.validate("User1@example.com", "user1@example.com"))
                .isInstanceOf(RegistrationValidationException.class)
                .hasMessageContaining("must not be your email");
    }
}
