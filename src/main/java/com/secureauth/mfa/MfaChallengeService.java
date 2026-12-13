package com.secureauth.mfa;

import com.secureauth.common.ClientRequest;
import com.secureauth.common.Sha256;
import com.secureauth.config.properties.MfaProperties;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Issues, looks up, and consumes short-lived MFA challenges.
 *
 * <p>Only a SHA-256 digest of the ticket is stored. Issuing a challenge invalidates any
 * outstanding challenge of the same purpose, so a user has at most one live challenge per
 * purpose.</p>
 */
@Service
public class MfaChallengeService {

    private static final int TICKET_BYTES = 32;
    private static final Duration RETENTION = Duration.ofHours(24);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final MfaChallengeRepository repository;
    private final MfaProperties properties;
    private final Clock clock;

    public MfaChallengeService(
            MfaChallengeRepository repository, MfaProperties properties, Clock clock) {
        this.repository = repository;
        this.properties = properties;
        this.clock = clock;
    }

    @Transactional
    public IssuedChallenge create(UUID userId, MfaChallengePurpose purpose, ClientRequest client) {
        Instant now = clock.instant();
        repository.consumeOutstanding(userId, purpose, now);
        repository.deleteExpiredBefore(now.minus(RETENTION));

        byte[] raw = new byte[TICKET_BYTES];
        RANDOM.nextBytes(raw);
        String ticket = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        Instant expiresAt = now.plus(properties.challengeTtl());

        repository.saveAndFlush(new MfaChallenge(
                userId,
                hash(ticket),
                purpose,
                expiresAt,
                client == null ? null : client.ipAddress(),
                client == null ? null : client.userAgent()));
        return new IssuedChallenge(ticket, purpose, expiresAt);
    }

    @Transactional(readOnly = true)
    public Optional<MfaChallenge> findUsable(String rawTicket, Instant now) {
        if (rawTicket == null || rawTicket.isBlank()) {
            return Optional.empty();
        }
        return repository.findByTicketHash(hash(rawTicket)).filter(challenge -> challenge.isUsable(now));
    }

    @Transactional(readOnly = true)
    public Optional<MfaChallenge> findUsable(
            String rawTicket, MfaChallengePurpose purpose, Instant now) {
        return findUsable(rawTicket, now).filter(challenge -> challenge.getPurpose() == purpose);
    }

    /**
     * Consumes a usable challenge belonging to the expected user and purpose. Returns
     * {@code true} only for the single winner of a concurrent redemption.
     */
    @Transactional
    public boolean consume(
            UUID challengeId,
            UUID userId,
            MfaChallengePurpose purpose,
            Instant now) {
        return repository.consume(challengeId, userId, purpose, now) == 1;
    }

    /**
     * Records a failed attempt and consumes the challenge once the attempt limit is hit.
     */
    @Transactional
    public void registerFailedAttempt(UUID challengeId) {
        repository.registerAttempt(challengeId, properties.maxAttempts(), clock.instant());
    }

    private static byte[] hash(String ticket) {
        return Sha256.bytes(ticket);
    }
}
