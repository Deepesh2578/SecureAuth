package com.secureauth.mfa;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface MfaChallengeRepository extends JpaRepository<MfaChallenge, UUID> {

    Optional<MfaChallenge> findByTicketHash(byte[] ticketHash);

    /**
     * Consumes a challenge atomically. Returns 1 only for the first caller and only while
     * the challenge is still unexpired, unconsumed, and belongs to the expected user and
     * purpose. The user/purpose predicates bind consumption to the authenticated principal
     * so a challenge id cannot be reused across accounts or flows.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaChallenge c
               set c.consumedAt = :now
             where c.id = :id
               and c.userId = :userId
               and c.purpose = :purpose
               and c.consumedAt is null
               and c.expiresAt > :now
            """)
    int consume(
            @Param("id") UUID id,
            @Param("userId") UUID userId,
            @Param("purpose") MfaChallengePurpose purpose,
            @Param("now") Instant now);

    /**
     * Records a failed attempt and consumes the challenge once the configured limit is
     * reached.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaChallenge c
               set c.attempts = c.attempts + 1,
                   c.consumedAt = case
                       when c.attempts + 1 >= :maxAttempts then :now
                       else c.consumedAt
                   end
             where c.id = :id
               and c.consumedAt is null
            """)
    int registerAttempt(
            @Param("id") UUID id,
            @Param("maxAttempts") int maxAttempts,
            @Param("now") Instant now);

    /**
     * Invalidates older outstanding challenges of the same purpose when a new one is
     * issued. This keeps at most one live challenge per purpose per user.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaChallenge c
               set c.consumedAt = :now
             where c.userId = :userId
               and c.purpose = :purpose
               and c.consumedAt is null
            """)
    int consumeOutstanding(
            @Param("userId") UUID userId,
            @Param("purpose") MfaChallengePurpose purpose,
            @Param("now") Instant now);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("delete from MfaChallenge c where c.expiresAt < :cutoff")
    int deleteExpiredBefore(@Param("cutoff") Instant cutoff);
}
