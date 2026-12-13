package com.secureauth.token;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    List<RefreshToken> findByFamilyIdOrderByIssuedAtAsc(UUID familyId);

    long countByFamilyIdAndUsedAtIsNullAndRevokedAtIsNull(UUID familyId);

    /**
     * Atomically consumes a token. The return value is the number of rows affected,
     * so exactly one caller can win a rotation race.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update RefreshToken t
               set t.usedAt = :usedAt
             where t.id = :id
               and t.usedAt is null
               and t.revokedAt is null
            """)
    int markUsed(@Param("id") UUID id, @Param("usedAt") Instant usedAt);

    /**
     * Links a consumed token to its replacement. Runs after the replacement row exists so
     * the self-referencing foreign key is satisfied.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update RefreshToken t
               set t.replacedByTokenId = :replacementTokenId
             where t.id = :id
               and t.replacedByTokenId is null
            """)
    int linkReplacement(
            @Param("id") UUID id, @Param("replacementTokenId") UUID replacementTokenId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update RefreshToken t
               set t.revokedAt = :revokedAt
             where t.familyId = :familyId
               and t.revokedAt is null
            """)
    int revokeFamily(@Param("familyId") UUID familyId, @Param("revokedAt") Instant revokedAt);
}
