package com.secureauth.mfa;

import com.secureauth.common.Base32;
import com.secureauth.common.HmacSha256;
import com.secureauth.config.properties.CryptoProperties;
import com.secureauth.config.properties.MfaProperties;
import com.secureauth.recovery.RecoveryCode;
import com.secureauth.recovery.RecoveryCodeRepository;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Generates and redeems single-use recovery codes.
 *
 * <p>Codes are 80-bit random values displayed once and stored only as HMAC-SHA-256
 * digests. A pepper kept outside the database means a database leak alone does not let an
 * attacker test candidate codes offline.</p>
 */
@Service
public class RecoveryCodeService {

    private static final int CODE_BYTES = 10;
    private static final int GROUP_SIZE = 4;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final RecoveryCodeRepository repository;
    private final MfaProperties mfaProperties;
    private final byte[] pepper;
    private final Clock clock;

    public RecoveryCodeService(
            RecoveryCodeRepository repository,
            MfaProperties mfaProperties,
            CryptoProperties cryptoProperties,
            Clock clock) {
        this.repository = repository;
        this.mfaProperties = mfaProperties;
        this.pepper = Base64.getDecoder().decode(cryptoProperties.recoveryCodePepper());
        this.clock = clock;
    }

    /**
     * Replaces every stored recovery code with a fresh set and returns the raw values.
     * The raw values are never persisted and must be shown to the user exactly once.
     */
    @Transactional
    public List<String> regenerate(UUID userId) {
        repository.deleteAllForUser(userId);
        repository.flush();

        List<String> rawCodes = new ArrayList<>(mfaProperties.recoveryCodeCount());
        for (int i = 0; i < mfaProperties.recoveryCodeCount(); i++) {
            String raw = randomCode();
            rawCodes.add(format(raw));
            // Store the digest of the canonical (unformatted) value to match lookup.
            repository.save(new RecoveryCode(userId, hash(raw)));
        }
        repository.flush();
        return List.copyOf(rawCodes);
    }

    /**
     * Atomically consumes a recovery code. Returns {@code true} only for the request that
     * wins the single-use update.
     */
    @Transactional
    public boolean redeem(UUID userId, String suppliedCode) {
        Optional<String> normalized = normalize(suppliedCode);
        if (normalized.isEmpty()) {
            return false;
        }
        byte[] digest = hash(normalized.get());
        return repository
                .findByUserIdAndCodeHash(userId, digest)
                .map(code -> repository.markUsed(code.getId(), clock.instant()) == 1)
                .orElse(false);
    }

    /**
     * Looks up an unused recovery code without consuming it. Callers that need a challenge
     * to be consumed first can separate the lookup from {@link #consume(UUID)}.
     */
    @Transactional(readOnly = true)
    public Optional<UUID> findUsable(UUID userId, String suppliedCode) {
        Optional<String> normalized = normalize(suppliedCode);
        if (normalized.isEmpty()) {
            return Optional.empty();
        }
        return repository
                .findByUserIdAndCodeHash(userId, hash(normalized.get()))
                .filter(code -> code.getUsedAt() == null)
                .map(code -> code.getId());
    }

    @Transactional
    public boolean consume(UUID codeId) {
        return repository.markUsed(codeId, clock.instant()) == 1;
    }

    public long remaining(UUID userId) {
        return repository.countByUserIdAndUsedAtIsNull(userId);
    }

    @Transactional
    public void deleteAll(UUID userId) {
        repository.deleteAllForUser(userId);
    }

    byte[] hash(String normalizedCode) {
        return HmacSha256.digest(pepper, normalizedCode);
    }

    static Optional<String> normalize(String suppliedCode) {
        if (suppliedCode == null) {
            return Optional.empty();
        }
        String normalized = suppliedCode
                .strip()
                .toUpperCase(Locale.ROOT)
                .replace("-", "")
                .replace(" ", "");
        if (normalized.isEmpty() || normalized.length() != 16) {
            return Optional.empty();
        }
        for (int i = 0; i < normalized.length(); i++) {
            char c = normalized.charAt(i);
            boolean valid = (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7');
            if (!valid) {
                return Optional.empty();
            }
        }
        return Optional.of(normalized);
    }

    private static String randomCode() {
        byte[] bytes = new byte[CODE_BYTES];
        RANDOM.nextBytes(bytes);
        return Base32.encode(bytes);
    }

    private static String format(String raw) {
        StringBuilder formatted = new StringBuilder(raw.length() + raw.length() / GROUP_SIZE);
        for (int i = 0; i < raw.length(); i++) {
            if (i > 0 && i % GROUP_SIZE == 0) {
                formatted.append('-');
            }
            formatted.append(raw.charAt(i));
        }
        return formatted.toString();
    }
}
