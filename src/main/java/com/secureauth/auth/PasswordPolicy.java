package com.secureauth.auth;

import com.secureauth.config.properties.AuthProperties;
import com.secureauth.exception.RegistrationValidationException;
import java.nio.charset.StandardCharsets;
import org.springframework.stereotype.Component;

/**
 * Password policy for new registrations.
 *
 * <p>BCrypt only considers the first 72 bytes, so the policy enforces both the configured
 * character range and the byte ceiling. Legacy or externally provisioned hashes are still
 * accepted at login because the policy is only applied when setting a password.</p>
 */
@Component
public class PasswordPolicy {

    private static final int BCRYPT_MAX_BYTES = 72;

    private final int minimumLength;
    private final int maximumLength;

    public PasswordPolicy(AuthProperties properties) {
        this.minimumLength = properties.passwordMinLength();
        this.maximumLength = properties.passwordMaxLength();
    }

    public void validate(String password, String normalizedEmail) {
        if (password == null || password.isEmpty()) {
            throw invalid("Password is required");
        }

        int characters = password.codePointCount(0, password.length());
        if (characters < minimumLength || characters > maximumLength) {
            throw invalid("Password must be between %d and %d characters"
                    .formatted(minimumLength, maximumLength));
        }
        if (password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            throw invalid("Password is too long; choose a shorter password");
        }

        boolean hasLetter = false;
        boolean hasDigit = false;
        for (int index = 0; index < password.length(); ) {
            int codePoint = password.codePointAt(index);
            if (Character.isISOControl(codePoint)) {
                throw invalid("Password must not contain control characters");
            }
            hasLetter |= Character.isLetter(codePoint);
            hasDigit |= Character.isDigit(codePoint);
            index += Character.charCount(codePoint);
        }
        if (!hasLetter || !hasDigit) {
            throw invalid("Password must contain at least one letter and one digit");
        }
        if (normalizedEmail != null && password.equalsIgnoreCase(normalizedEmail)) {
            throw invalid("Password must not be your email address");
        }
    }

    private static RegistrationValidationException invalid(String detail) {
        return new RegistrationValidationException("password", detail);
    }
}
