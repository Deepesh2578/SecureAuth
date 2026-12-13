package com.secureauth.mfa;

import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface MfaConfigurationRepository extends JpaRepository<MfaConfiguration, UUID> {

    Optional<MfaConfiguration> findByUserId(UUID userId);

    boolean existsByUserIdAndEnabledTrue(UUID userId);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from MfaConfiguration c where c.userId = :userId")
    Optional<MfaConfiguration> findByUserIdForUpdate(@Param("userId") UUID userId);

    /**
     * Creates or replaces a pending enrollment. The {@code WHERE} clause prevents an
     * already-enabled configuration from being overwritten. Using an upsert means two
     * concurrent enrollment requests cannot collide on the unique user id.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query(value = """
            insert into mfa_configurations
                (id, user_id, secret_ciphertext, secret_key_id, enabled, pending_expires_at,
                 failed_attempts, created_at, updated_at, version)
            values
                (gen_random_uuid(), :userId, :secretCiphertext, :secretKeyId, false, :pendingExpiresAt,
                 0, now(), now(), 0)
            on conflict (user_id) do update
               set secret_ciphertext = excluded.secret_ciphertext,
                   secret_key_id = excluded.secret_key_id,
                   enabled = false,
                   confirmed_at = null,
                   pending_expires_at = excluded.pending_expires_at,
                   last_accepted_step = null,
                   failed_attempts = 0,
                   locked_until = null,
                   updated_at = now(),
                   version = mfa_configurations.version + 1
             where mfa_configurations.enabled = false
            """, nativeQuery = true)
    int upsertPending(
            @Param("userId") UUID userId,
            @Param("secretCiphertext") byte[] secretCiphertext,
            @Param("secretKeyId") String secretKeyId,
            @Param("pendingExpiresAt") Instant pendingExpiresAt);

    /**
     * Enables a pending configuration only if it has not expired and has not already been
     * enabled. Returns 1 for the single winner of a concurrent confirmation race.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaConfiguration c
               set c.enabled = true,
                   c.confirmedAt = :now,
                   c.pendingExpiresAt = null,
                   c.lastAcceptedStep = :step,
                   c.failedAttempts = 0,
                   c.lockedUntil = null,
                   c.updatedAt = :now
             where c.userId = :userId
               and c.enabled = false
               and c.pendingExpiresAt is not null
               and c.pendingExpiresAt > :now
            """)
    int confirmIfPending(
            @Param("userId") UUID userId,
            @Param("now") Instant now,
            @Param("step") long step);

    /**
     * Accepts a TOTP time-step only if it is newer than the last accepted step. This is
     * the durable replay guard: the same code can never authenticate twice for a user.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaConfiguration c
               set c.lastAcceptedStep = :step,
                   c.lastUsedAt = :now,
                   c.failedAttempts = 0,
                   c.lockedUntil = null,
                   c.updatedAt = :now
             where c.userId = :userId
               and c.enabled = true
               and (c.lastAcceptedStep is null or c.lastAcceptedStep < :step)
            """)
    int acceptTotpStep(
            @Param("userId") UUID userId,
            @Param("step") long step,
            @Param("now") Instant now);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaConfiguration c
               set c.failedAttempts = c.failedAttempts + 1,
                   c.lockedUntil = case
                       when c.failedAttempts + 1 >= :threshold then :lockedUntil
                       else c.lockedUntil
                   end,
                   c.updatedAt = :now
             where c.userId = :userId
            """)
    int registerFailedAttempt(
            @Param("userId") UUID userId,
            @Param("threshold") int threshold,
            @Param("lockedUntil") Instant lockedUntil,
            @Param("now") Instant now);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update MfaConfiguration c
               set c.failedAttempts = 0,
                   c.lockedUntil = null,
                   c.updatedAt = :now
             where c.userId = :userId
            """)
    int clearFailedAttempts(@Param("userId") UUID userId, @Param("now") Instant now);
}
