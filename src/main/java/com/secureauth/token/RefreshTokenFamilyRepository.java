package com.secureauth.token;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RefreshTokenFamilyRepository extends JpaRepository<RefreshTokenFamily, UUID> {

    List<RefreshTokenFamily> findByUserIdAndRevokedAtIsNull(UUID userId);

    long countByUserIdAndRevokedAtIsNull(UUID userId);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update RefreshTokenFamily f
               set f.revokedAt = :revokedAt,
                   f.revocationReason = :reason
             where f.id = :id
               and f.revokedAt is null
            """)
    int revoke(
            @Param("id") UUID id,
            @Param("revokedAt") Instant revokedAt,
            @Param("reason") RevocationReason reason);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            update RefreshTokenFamily f
               set f.revokedAt = :revokedAt,
                   f.revocationReason = :reason
             where f.userId = :userId
               and f.revokedAt is null
            """)
    int revokeAllActiveForUser(
            @Param("userId") UUID userId,
            @Param("revokedAt") Instant revokedAt,
            @Param("reason") RevocationReason reason);
}
