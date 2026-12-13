package com.secureauth.common;

import com.secureauth.exception.RegistrationValidationException;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Normalizes email addresses before persistence and lookup.
 *
 * <p>Addresses are trimmed and lower-cased so the database's {@code lower(email)} unique
 * index and application lookups agree. The local part of an address is technically
 * case-sensitive, but normalizing the whole address is the common, defensible trade-off
 * for account identity. Unicode addresses are accepted; IDN domain conversion is left to
 * a future email-verification phase.</p>
 */
public final class EmailNormalizer {

    public static final int MAX_ADDRESS_LENGTH = 254;
    public static final int MAX_LOCAL_PART_LENGTH = 64;
    public static final int MAX_DOMAIN_LENGTH = 253;

    private static final Pattern SHAPE = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private EmailNormalizer() {
    }

    /**
     * Normalizes and validates a registration email.
     *
     * @throws RegistrationValidationException when the address cannot be normalized
     */
    public static String normalize(String rawEmail) {
        return normalizeOptional(rawEmail).orElseThrow(
                () -> new RegistrationValidationException("email", "Enter a valid email address"));
    }

    public static Optional<String> normalizeOptional(String rawEmail) {
        if (rawEmail == null) {
            return Optional.empty();
        }
        String trimmed = rawEmail.strip();
        if (trimmed.isEmpty() || trimmed.length() > MAX_ADDRESS_LENGTH) {
            return Optional.empty();
        }
        if (!SHAPE.matcher(trimmed).matches()) {
            return Optional.empty();
        }

        String normalized = trimmed.toLowerCase(Locale.ROOT);
        int at = normalized.lastIndexOf('@');
        String local = normalized.substring(0, at);
        String domain = normalized.substring(at + 1);

        if (local.length() > MAX_LOCAL_PART_LENGTH
                || domain.length() > MAX_DOMAIN_LENGTH
                || local.startsWith(".")
                || local.endsWith(".")
                || local.contains("..")
                || domain.startsWith(".")
                || domain.endsWith(".")
                || domain.contains("..")) {
            return Optional.empty();
        }
        return Optional.of(normalized);
    }
}
