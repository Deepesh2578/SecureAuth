package com.secureauth.token;

import com.secureauth.config.properties.JwtProperties;
import com.secureauth.security.revocation.RevocationStore;
import com.secureauth.security.revocation.RevocationStoreUnavailableException;
import com.secureauth.user.UserRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Revokes refresh families in an independent transaction.
 *
 * <p>Reuse detection must commit the revocation and then reject the request. If the
 * revocation ran in the caller's transaction, the rejection would roll it back. Running
 * it in {@code REQUIRES_NEW} also means a failed rotation can never undo the lockout.</p>
 */
@Service
public class RefreshSessionRevoker {

    private static final Logger log = LoggerFactory.getLogger(RefreshSessionRevoker.class);

    private final RefreshTokenFamilyRepository familyRepository;
    private final RefreshTokenRepository tokenRepository;
    private final UserRepository userRepository;
    private final RevocationStore revocationStore;
    private final JwtProperties jwtProperties;
    private final Clock clock;

    public RefreshSessionRevoker(
            RefreshTokenFamilyRepository familyRepository,
            RefreshTokenRepository tokenRepository,
            UserRepository userRepository,
            RevocationStore revocationStore,
            JwtProperties jwtProperties,
            Clock clock) {
        this.familyRepository = familyRepository;
        this.tokenRepository = tokenRepository;
        this.userRepository = userRepository;
        this.revocationStore = revocationStore;
        this.jwtProperties = jwtProperties;
        this.clock = clock;
    }

    @Transactional(
            propagation = Propagation.REQUIRES_NEW,
            noRollbackFor = RevocationStoreUnavailableException.class)
    public void revoke(UUID familyId, RevocationReason reason) {
        revokeInternal(familyId, clock.instant(), reason);
    }

    /**
     * Revokes every active family for a user. Database revocations always commit, even when
     * one or more Redis writes fail; the caller still receives the failure so it cannot
     * report a success that would leave access tokens usable.
     */
    @Transactional(
            propagation = Propagation.REQUIRES_NEW,
            noRollbackFor = RevocationStoreUnavailableException.class)
    public int revokeAll(UUID userId, RevocationReason reason) {
        // Hold the same identity-row lock as startSession so a family cannot be inserted
        // after this snapshot but before this transaction commits.
        if (userRepository.findByIdForUpdate(userId).isEmpty()) {
            return 0;
        }

        Instant now = clock.instant();
        List<RefreshTokenFamily> families = familyRepository.findByUserIdAndRevokedAtIsNull(userId);
        RevocationStoreUnavailableException failure = null;
        for (RefreshTokenFamily family : families) {
            try {
                revokeInternal(family.getId(), now, reason);
            } catch (RevocationStoreUnavailableException ex) {
                failure = ex;
            }
        }
        if (failure != null) {
            throw failure;
        }
        return families.size();
    }

    private void revokeInternal(UUID familyId, Instant now, RevocationReason reason) {
        familyRepository.revoke(familyId, now, reason);
        tokenRepository.revokeFamily(familyId, now);

        Instant accessTokenHorizon = now.plus(jwtProperties.accessTokenTtl()).plus(jwtProperties.clockSkew());
        try {
            revocationStore.revokeSession(familyId, accessTokenHorizon, reason.name());
        } catch (RevocationStoreUnavailableException ex) {
            // Keep the database revocation (this method is noRollbackFor the exception) but
            // propagate the failure. Without the Redis key the access token can become valid
            // again once Redis recovers, so callers must not report logout as complete.
            log.error("Unable to revoke access-token session {} in Redis", familyId, ex);
            throw ex;
        }
    }
}
