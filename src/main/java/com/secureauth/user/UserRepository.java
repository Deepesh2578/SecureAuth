package com.secureauth.user;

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

public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmailIgnoreCase(String email);

    boolean existsByEmailIgnoreCase(String email);

    /**
     * Locks the identity row for the duration of the current transaction. Session
     * creation and revoke-all use the same row so a new session cannot be inserted
     * between revoke-all's snapshot and its commit.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :userId")
    Optional<User> findByIdForUpdate(@Param("userId") UUID userId);

    /**
     * Atomically records a failed password attempt and applies a temporary lock when the
     * threshold is reached. Doing the increment and the conditional lock in one statement
     * prevents concurrent failures from losing counts.
     */
    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update User u
               set u.failedLoginAttempts = u.failedLoginAttempts + 1,
                   u.lockedUntil = case
                       when u.failedLoginAttempts + 1 >= :threshold then :lockedUntil
                       else u.lockedUntil
                   end
             where u.id = :userId
            """)
    int registerFailedLogin(
            @Param("userId") UUID userId,
            @Param("threshold") int threshold,
            @Param("lockedUntil") Instant lockedUntil);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update User u
               set u.failedLoginAttempts = 0,
                   u.lockedUntil = null
             where u.id = :userId
               and u.lockedUntil is not null
               and u.lockedUntil <= :now
            """)
    int clearExpiredLock(@Param("userId") UUID userId, @Param("now") Instant now);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update User u
               set u.failedLoginAttempts = 0,
                   u.lockedUntil = null
             where u.id = :userId
            """)
    int clearFailedLogins(@Param("userId") UUID userId);

    @Transactional
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update User u
               set u.failedLoginAttempts = 0,
                   u.lockedUntil = null,
                   u.lastLoginAt = :loginAt
             where u.id = :userId
            """)
    int recordSuccessfulLogin(
            @Param("userId") UUID userId, @Param("loginAt") Instant loginAt);
}
