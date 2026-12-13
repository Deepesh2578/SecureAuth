package com.secureauth.recovery;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RecoveryCodeRepository extends JpaRepository<RecoveryCode, UUID> {

    List<RecoveryCode> findByUserIdAndUsedAtIsNullOrderByCreatedAtAsc(UUID userId);

    Optional<RecoveryCode> findByUserIdAndCodeHash(UUID userId, byte[] codeHash);

    long countByUserIdAndUsedAtIsNull(UUID userId);

    /**
     * Atomically consumes a recovery code. Returns 1 only for the first redeemer.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("update RecoveryCode c set c.usedAt = :usedAt where c.id = :id and c.usedAt is null")
    int markUsed(@Param("id") UUID id, @Param("usedAt") Instant usedAt);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("delete from RecoveryCode c where c.userId = :userId")
    int deleteAllForUser(@Param("userId") UUID userId);
}
