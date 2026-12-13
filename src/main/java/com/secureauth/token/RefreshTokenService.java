package com.secureauth.token;

import com.secureauth.config.properties.AuthProperties;
import com.secureauth.config.properties.JwtProperties;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.user.AccountStatus;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Starts, rotates, and revokes refresh-token sessions.
 *
 * <p>Rotation is one-time-use: the database atomically marks the presented token as
 * consumed before a replacement is created. Reuse within the configured grace period is
 * treated as a concurrent duplicate and rejected without destroying the winning
 * session; reuse outside that window revokes the whole family and its access-token
 * session.</p>
 */
@Service
@Transactional
public class RefreshTokenService {

    private static final int MAX_IP_LENGTH = 45;
    private static final int MAX_USER_AGENT_LENGTH = 512;

    private final RefreshTokenFamilyRepository familyRepository;
    private final RefreshTokenRepository tokenRepository;
    private final UserRepository userRepository;
    private final com.secureauth.role.UserRoleRepository userRoleRepository;
    private final RefreshSessionRevoker revoker;
    private final JwtService jwtService;
    private final AuthProperties authProperties;
    private final JwtProperties jwtProperties;
    private final Clock clock;

    public RefreshTokenService(
            RefreshTokenFamilyRepository familyRepository,
            RefreshTokenRepository tokenRepository,
            UserRepository userRepository,
            com.secureauth.role.UserRoleRepository userRoleRepository,
            RefreshSessionRevoker revoker,
            JwtService jwtService,
            AuthProperties authProperties,
            JwtProperties jwtProperties,
            Clock clock) {
        this.familyRepository = familyRepository;
        this.tokenRepository = tokenRepository;
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.revoker = revoker;
        this.jwtService = jwtService;
        this.authProperties = authProperties;
        this.jwtProperties = jwtProperties;
        this.clock = clock;
    }

    public IssuedTokens startSession(
            UUID userId, boolean mfaAuthenticated, String clientIp, String userAgent) {
        // Serialize with revokeAllSessions: a concurrent revoke either sees this session
        // in its snapshot or runs after this transaction, never in the middle of its scan.
        User user = userRepository
                .findByIdForUpdate(userId)
                .orElseThrow(() -> new RefreshTokenException(
                        RefreshTokenException.Reason.INVALID, "User is not available"));
        requireActive(user);

        List<String> roles = userRoleRepository.findRoleNamesByUserId(user.getId());
        if (roles.contains(JwtService.ROLE_ADMIN) && !mfaAuthenticated) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.MFA_REQUIRED,
                    "Administrator accounts require MFA");
        }

        Instant now = clock.instant();
        Instant familyExpiresAt = now.plus(authProperties.refreshFamilyMaxLifetime());
        String ip = truncate(clientIp, MAX_IP_LENGTH);
        String agent = truncate(userAgent, MAX_USER_AGENT_LENGTH);

        RefreshTokenFamily family = familyRepository.saveAndFlush(new RefreshTokenFamily(
                user.getId(), familyExpiresAt, ip, agent, mfaAuthenticated));

        String rawRefreshToken = RefreshTokenHasher.generate();
        Instant refreshExpiresAt = earliest(now.plus(authProperties.refreshTokenTtl()), familyExpiresAt);
        tokenRepository.saveAndFlush(new RefreshToken(
                family.getId(), RefreshTokenHasher.hash(rawRefreshToken), refreshExpiresAt, ip, agent));

        String accessToken =
                jwtService.issueAccessToken(user.getId(), family.getId(), roles, mfaAuthenticated);

        // Keep the login statistic in the same transaction as the session it describes.
        userRepository.recordSuccessfulLogin(user.getId(), now);

        return new IssuedTokens(
                accessToken,
                rawRefreshToken,
                family.getId(),
                now.plus(jwtProperties.accessTokenTtl()),
                refreshExpiresAt,
                mfaAuthenticated);
    }

    public IssuedTokens rotate(String rawRefreshToken, String clientIp, String userAgent) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.INVALID, "Refresh token is required");
        }

        Instant now = clock.instant();
        RefreshToken current = tokenRepository
                .findByTokenHash(RefreshTokenHasher.hash(rawRefreshToken))
                .orElseThrow(() -> new RefreshTokenException(
                        RefreshTokenException.Reason.INVALID, "Refresh token is invalid"));

        if (current.getRevokedAt() != null) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.REVOKED, "Refresh token is revoked");
        }
        if (!current.getExpiresAt().isAfter(now)) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.EXPIRED, "Refresh token has expired");
        }

        RefreshTokenFamily family = familyRepository
                .findById(current.getFamilyId())
                .orElseThrow(() -> new RefreshTokenException(
                        RefreshTokenException.Reason.INVALID, "Refresh token family is missing"));

        if (family.getRevokedAt() != null) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.REVOKED, "Refresh session is revoked");
        }
        if (!family.getExpiresAt().isAfter(now)) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.SESSION_EXPIRED, "Refresh session has expired");
        }
        if (current.getUsedAt() != null) {
            handleReuse(current, family, now);
        }

        User user = requireUser(family.getUserId());
        requireActive(user);

        int consumed = tokenRepository.markUsed(current.getId(), now);
        if (consumed == 0) {
            RefreshToken latest = tokenRepository
                    .findById(current.getId())
                    .orElseThrow(() -> new RefreshTokenException(
                            RefreshTokenException.Reason.INVALID, "Refresh token is invalid"));
            handleReuse(latest, family, now);
        }

        String rawReplacement = RefreshTokenHasher.generate();
        Instant refreshExpiresAt = earliest(now.plus(authProperties.refreshTokenTtl()), family.getExpiresAt());
        if (!refreshExpiresAt.isAfter(now)) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.SESSION_EXPIRED, "Refresh session has expired");
        }

        String ip = truncate(clientIp, MAX_IP_LENGTH);
        String agent = truncate(userAgent, MAX_USER_AGENT_LENGTH);
        RefreshToken replacement = tokenRepository.saveAndFlush(new RefreshToken(
                family.getId(), RefreshTokenHasher.hash(rawReplacement), refreshExpiresAt, ip, agent));

        int linked = tokenRepository.linkReplacement(current.getId(), replacement.getId());
        if (linked != 1) {
            throw new IllegalStateException("Unable to link refresh-token rotation");
        }

        List<String> roles = userRoleRepository.findRoleNamesByUserId(user.getId());
        String accessToken =
                jwtService.issueAccessToken(user.getId(), family.getId(), roles, family.isMfaAuthenticated());

        return new IssuedTokens(
                accessToken,
                rawReplacement,
                family.getId(),
                now.plus(jwtProperties.accessTokenTtl()),
                refreshExpiresAt,
                family.isMfaAuthenticated());
    }

    /**
     * Revokes the session owning a refresh token. Missing or malformed tokens are treated
     * as an idempotent no-op so logout cannot be used as a token oracle.
     */
    public Optional<UUID> revokeSessionByToken(String rawRefreshToken, RevocationReason reason) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            return Optional.empty();
        }
        return tokenRepository
                .findByTokenHash(RefreshTokenHasher.hash(rawRefreshToken))
                .map(RefreshToken::getFamilyId)
                .map(familyId -> {
                    revoker.revoke(familyId, reason);
                    return familyId;
                });
    }

    public boolean revokeSession(UUID sessionId, RevocationReason reason) {
        if (!familyRepository.existsById(sessionId)) {
            return false;
        }
        revoker.revoke(sessionId, reason);
        return true;
    }

    public int revokeAllSessions(UUID userId, RevocationReason reason) {
        return revoker.revokeAll(userId, reason);
    }

    private void handleReuse(RefreshToken token, RefreshTokenFamily family, Instant now) {
        if (token.getRevokedAt() != null) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.REVOKED, "Refresh token is revoked");
        }
        if (token.getUsedAt() == null) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.INVALID, "Refresh token is invalid");
        }

        boolean withinGrace = !token.getUsedAt()
                .plus(authProperties.refreshReuseGrace())
                .isBefore(now);
        UUID replacementId = token.getReplacedByTokenId();
        if (withinGrace && replacementId != null) {
            RefreshToken replacement = tokenRepository.findById(replacementId).orElse(null);
            if (replacement != null
                    && replacement.getUsedAt() == null
                    && replacement.getRevokedAt() == null
                    && replacement.getExpiresAt().isAfter(now)) {
                // A second tab (or a retried request) presented the same token inside the
                // grace window. Another request has already rotated it successfully, so the
                // family must survive and the caller must not clear the new cookie.
                throw new RefreshTokenException(
                        RefreshTokenException.Reason.CONCURRENT_ROTATION,
                        "Refresh token was rotated by a concurrent request");
            }
        }

        revoker.revoke(family.getId(), RevocationReason.TOKEN_REUSE);
        throw new RefreshTokenException(
                RefreshTokenException.Reason.REUSE_DETECTED,
                "Refresh token reuse detected; session revoked");
    }

    private User requireUser(UUID userId) {
        return userRepository
                .findById(userId)
                .orElseThrow(() -> new RefreshTokenException(
                        RefreshTokenException.Reason.INVALID, "User is not available"));
    }

    private static void requireActive(User user) {
        if (user.getStatus() != AccountStatus.ACTIVE) {
            throw new RefreshTokenException(
                    RefreshTokenException.Reason.ACCOUNT_NOT_ACTIVE, "Account is not active");
        }
    }

    private static Instant earliest(Instant first, Instant second) {
        return first.isBefore(second) ? first : second;
    }

    private static String truncate(String value, int maximumLength) {
        if (value == null) {
            return null;
        }
        String trimmed = value.strip();
        if (trimmed.isEmpty()) {
            return null;
        }
        return trimmed.length() <= maximumLength ? trimmed : trimmed.substring(0, maximumLength);
    }
}
