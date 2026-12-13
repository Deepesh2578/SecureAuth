package com.secureauth.mfa;

import com.secureauth.auth.AuthRateLimitService;
import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.common.ClientRequest;
import com.secureauth.config.properties.MfaProperties;
import com.secureauth.exception.InvalidCredentialsException;
import com.secureauth.exception.MfaAlreadyEnabledException;
import com.secureauth.exception.MfaChallengeInvalidException;
import com.secureauth.exception.MfaLockedException;
import com.secureauth.exception.MfaNotEnabledException;
import com.secureauth.exception.MfaVerificationException;
import com.secureauth.token.IssuedTokens;
import com.secureauth.token.RefreshTokenService;
import com.secureauth.token.RevocationReason;
import com.secureauth.user.AccountStatus;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Enrollment, login verification, recovery, and management of TOTP MFA.
 *
 * <p>Failure counters are committed even when verification is rejected, so an attacker
 * cannot avoid the lockout by forcing a rollback.</p>
 */
@Service
public class MfaManagementService {

    private static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository userRepository;
    private final MfaConfigurationRepository configurationRepository;
    private final MfaChallengeService challengeService;
    private final TotpSecretCipher secretCipher;
    private final TotpService totpService;
    private final RecoveryCodeService recoveryCodeService;
    private final QrCodeRenderer qrCodeRenderer;
    private final RefreshTokenService refreshTokenService;
    private final AuthRateLimitService rateLimitService;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final MfaProperties properties;
    private final Clock clock;

    public MfaManagementService(
            UserRepository userRepository,
            MfaConfigurationRepository configurationRepository,
            MfaChallengeService challengeService,
            TotpSecretCipher secretCipher,
            TotpService totpService,
            RecoveryCodeService recoveryCodeService,
            QrCodeRenderer qrCodeRenderer,
            RefreshTokenService refreshTokenService,
            AuthRateLimitService rateLimitService,
            PasswordEncoder passwordEncoder,
            AuditService auditService,
            MfaProperties properties,
            Clock clock) {
        this.userRepository = userRepository;
        this.configurationRepository = configurationRepository;
        this.challengeService = challengeService;
        this.secretCipher = secretCipher;
        this.totpService = totpService;
        this.recoveryCodeService = recoveryCodeService;
        this.qrCodeRenderer = qrCodeRenderer;
        this.refreshTokenService = refreshTokenService;
        this.rateLimitService = rateLimitService;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * Verifies the account password before an authenticated user may start enrollment.
     * A successful step-up issues a single-use ENROLL challenge; the enrollment endpoints
     * only accept requests authenticated by that challenge, so an access token alone can
     * never bind attacker-controlled MFA to the account.
     */
    @Transactional
    public IssuedChallenge reauthenticateForEnrollment(
            UUID userId, String password, ClientRequest client) {
        rateLimitService.checkMfaEnrollUser(userId);
        User user = requireUser(userId);
        requirePassword(user, password, client);

        MfaConfiguration configuration =
                configurationRepository.findByUserId(userId).orElse(null);
        if (configuration != null && configuration.isEnabled()) {
            throw new MfaAlreadyEnabledException();
        }
        return challengeService.create(userId, MfaChallengePurpose.ENROLL, client);
    }

    @Transactional
    public MfaEnrollment enroll(UUID userId, ClientRequest client) {
        rateLimitService.checkMfaEnrollUser(userId);
        User user = requireUser(userId);
        Instant now = clock.instant();

        MfaConfiguration configuration =
                configurationRepository.findByUserIdForUpdate(userId).orElse(null);
        if (configuration != null && configuration.isEnabled()) {
            throw new MfaAlreadyEnabledException();
        }

        byte[] secret = totpService.generateSecret();
        byte[] ciphertext = secretCipher.encrypt(userId, secret);
        Instant expiresAt = now.plus(properties.pendingTtl());

        if (configuration == null) {
            int upserted = configurationRepository.upsertPending(
                    userId, ciphertext, secretCipher.keyId(), expiresAt);
            if (upserted != 1) {
                throw new MfaAlreadyEnabledException();
            }
        } else {
            configuration.resetPending(ciphertext, secretCipher.keyId(), expiresAt);
            configurationRepository.saveAndFlush(configuration);
        }

        String otpauthUri = totpService.provisioningUri(secret, user.getEmail());
        String qrCode = qrCodeRenderer.renderBase64Png(otpauthUri);

        auditService.record(
                AuditEventType.MFA_ENROLLMENT_STARTED,
                AuditOutcome.SUCCESS,
                userId,
                user.getEmail(),
                client,
                Map.of("expiresAt", expiresAt.toString()));

        return new MfaEnrollment(
                com.secureauth.common.Base32.encode(secret),
                otpauthUri,
                qrCode,
                expiresAt,
                properties.issuer(),
                properties.digits(),
                properties.periodSeconds());
    }

    @Transactional(noRollbackFor = {
            MfaVerificationException.class,
            MfaLockedException.class
    })
    public MfaConfirmation confirm(
            UUID userId, UUID enrollmentChallengeId, String code, ClientRequest client) {
        if (enrollmentChallengeId == null) {
            throw new MfaChallengeInvalidException();
        }
        rateLimitService.checkMfaEnrollUser(userId);
        User user = requireUser(userId);
        Instant now = clock.instant();

        MfaConfiguration configuration = configurationRepository
                .findByUserIdForUpdate(userId)
                .orElseThrow(MfaVerificationException::new);
        if (configuration.isEnabled()) {
            throw new MfaAlreadyEnabledException();
        }
        if (configuration.isPendingExpired(now)) {
            auditFailure(userId, user.getEmail(), "enrollment_expired", client);
            throw new MfaVerificationException();
        }

        byte[] secret = decrypt(configuration);
        long step;
        try {
            step = requireEnrollmentTotp(userId, configuration, secret, code, now, user, client);
        } catch (MfaVerificationException ex) {
            challengeService.registerFailedAttempt(enrollmentChallengeId);
            throw ex;
        }

        // Consume the step-up challenge before committing any security-state change. The
        // conditional update enforces expiry, single use, purpose, and user binding. A
        // failure here rolls the whole transaction back because MfaChallengeInvalidException
        // is intentionally not in noRollbackFor.
        if (!challengeService.consume(
                enrollmentChallengeId, userId, MfaChallengePurpose.ENROLL, now)) {
            auditFailure(userId, user.getEmail(), "enrollment_challenge_invalid", client);
            throw new MfaChallengeInvalidException();
        }

        int confirmed = configurationRepository.confirmIfPending(userId, now, step);
        if (confirmed != 1) {
            auditFailure(userId, user.getEmail(), "enrollment_conflict", client);
            throw new MfaChallengeInvalidException();
        }

        List<String> recoveryCodes = recoveryCodeService.regenerate(userId);
        refreshTokenService.revokeAllSessions(userId, RevocationReason.MFA_ENROLLED);

        IssuedTokens tokens = refreshTokenService.startSession(
                userId, true, client.ipAddress(), client.userAgent());

        // The successful-completion audit is written by the controller only after this
        // transaction has committed, so a rollback cannot leave a false SUCCESS event.
        return new MfaConfirmation(tokens, recoveryCodes, user.getEmail());
    }

    @Transactional(noRollbackFor = {
            MfaVerificationException.class,
            MfaLockedException.class,
            MfaChallengeInvalidException.class
    })
    public IssuedTokens verifyTotp(String rawTicket, String code, ClientRequest client) {
        rateLimitService.checkMfaChallengeIp(client.rateLimitIp());
        rateLimitService.checkMfaVerifyTicket(rawTicket);
        Instant now = clock.instant();

        MfaChallenge challenge = challengeService
                .findUsable(rawTicket, MfaChallengePurpose.LOGIN, now)
                .orElseThrow(MfaChallengeInvalidException::new);

        User user = requireUser(challenge.getUserId());
        MfaConfiguration configuration = configurationRepository
                .findByUserIdForUpdate(challenge.getUserId())
                .filter(MfaConfiguration::isEnabled)
                .orElseThrow(MfaChallengeInvalidException::new);

        byte[] secret = decrypt(configuration);
        try {
            requireValidTotp(challenge.getUserId(), configuration, secret, code, now, user, client);
        } catch (MfaVerificationException ex) {
            challengeService.registerFailedAttempt(challenge.getId());
            throw ex;
        }

        if (!challengeService.consume(
                challenge.getId(),
                challenge.getUserId(),
                MfaChallengePurpose.LOGIN,
                now)) {
            throw new MfaChallengeInvalidException();
        }

        IssuedTokens tokens = refreshTokenService.startSession(
                challenge.getUserId(), true, client.ipAddress(), client.userAgent());
        auditService.record(
                AuditEventType.MFA_VERIFIED,
                AuditOutcome.SUCCESS,
                user.getId(),
                user.getEmail(),
                client,
                Map.of("sessionId", tokens.sessionId().toString(), "factor", "totp"));
        return tokens;
    }

    @Transactional(noRollbackFor = {
            MfaVerificationException.class,
            MfaLockedException.class,
            MfaChallengeInvalidException.class
    })
    public IssuedTokens verifyRecovery(String rawTicket, String code, ClientRequest client) {
        rateLimitService.checkMfaChallengeIp(client.rateLimitIp());
        rateLimitService.checkMfaVerifyTicket(rawTicket);
        Instant now = clock.instant();

        MfaChallenge challenge = challengeService
                .findUsable(rawTicket, MfaChallengePurpose.LOGIN, now)
                .orElseThrow(MfaChallengeInvalidException::new);

        UUID userId = challenge.getUserId();
        rateLimitService.checkRecoveryRedeemUser(userId);
        User user = requireUser(userId);

        MfaConfiguration configuration = configurationRepository
                .findByUserIdForUpdate(userId)
                .filter(MfaConfiguration::isEnabled)
                .orElseThrow(MfaChallengeInvalidException::new);
        if (configuration.isLocked(now)) {
            throw new MfaLockedException();
        }

        Optional<UUID> codeId = recoveryCodeService.findUsable(userId, code);
        if (codeId.isEmpty()) {
            challengeService.registerFailedAttempt(challenge.getId());
            registerConfigurationFailure(userId, configuration, now, user, client, "recovery_code_invalid");
            throw new MfaVerificationException();
        }

        if (!challengeService.consume(
                challenge.getId(),
                challenge.getUserId(),
                MfaChallengePurpose.LOGIN,
                now)) {
            throw new MfaChallengeInvalidException();
        }
        if (!recoveryCodeService.consume(codeId.get())) {
            throw new MfaVerificationException();
        }
        configurationRepository.clearFailedAttempts(userId, now);

        // A recovery code is a break-glass credential: invalidate every other session.
        refreshTokenService.revokeAllSessions(userId, RevocationReason.MFA_RECOVERY_LOGIN);
        IssuedTokens tokens = refreshTokenService.startSession(
                userId, true, client.ipAddress(), client.userAgent());

        auditService.record(
                AuditEventType.MFA_RECOVERY_CODE_USED,
                AuditOutcome.SUCCESS,
                userId,
                user.getEmail(),
                client,
                Map.of("sessionId", tokens.sessionId().toString()));
        return tokens;
    }

    @Transactional(noRollbackFor = {
            MfaVerificationException.class,
            MfaLockedException.class
    })
    public void disable(
            UUID userId,
            String password,
            MfaFactor factor,
            String code,
            ClientRequest client) {
        rateLimitService.checkMfaManageUser(userId);
        User user = requireUser(userId);
        Instant now = clock.instant();

        MfaConfiguration configuration = configurationRepository
                .findByUserIdForUpdate(userId)
                .orElseThrow(MfaNotEnabledException::new);
        if (!configuration.isEnabled()) {
            throw new MfaNotEnabledException();
        }

        requirePassword(user, password, client);
        verifyReauthentication(userId, configuration, factor, code, now, user, client);

        configurationRepository.delete(configuration);
        configurationRepository.flush();
        recoveryCodeService.deleteAll(userId);
        refreshTokenService.revokeAllSessions(userId, RevocationReason.MFA_DISABLED);

        auditService.record(
                AuditEventType.MFA_DISABLED,
                AuditOutcome.SUCCESS,
                userId,
                user.getEmail(),
                client,
                Map.of("factor", factor.name()));
    }

    @Transactional(noRollbackFor = {
            MfaVerificationException.class,
            MfaLockedException.class
    })
    public List<String> regenerateRecoveryCodes(
            UUID userId, String password, MfaFactor factor, String code, ClientRequest client) {
        rateLimitService.checkMfaManageUser(userId);
        User user = requireUser(userId);
        Instant now = clock.instant();

        MfaConfiguration configuration = configurationRepository
                .findByUserIdForUpdate(userId)
                .orElseThrow(MfaNotEnabledException::new);
        if (!configuration.isEnabled()) {
            throw new MfaNotEnabledException();
        }

        requirePassword(user, password, client);
        verifyReauthentication(userId, configuration, factor, code, now, user, client);

        List<String> codes = recoveryCodeService.regenerate(userId);
        auditService.record(
                AuditEventType.MFA_RECOVERY_CODES_REGENERATED,
                AuditOutcome.SUCCESS,
                userId,
                user.getEmail(),
                client,
                Map.of("count", codes.size()));
        return codes;
    }

    @Transactional(readOnly = true)
    public MfaStatus status(UUID userId) {
        Instant now = clock.instant();
        MfaConfiguration configuration = configurationRepository.findByUserId(userId).orElse(null);
        if (configuration == null) {
            return new MfaStatus(false, false, null, null, null, 0, false, null);
        }
        long remaining = recoveryCodeService.remaining(userId);
        boolean pending = !configuration.isEnabled()
                && configuration.getPendingExpiresAt() != null
                && configuration.getPendingExpiresAt().isAfter(now);
        return new MfaStatus(
                configuration.isEnabled(),
                pending,
                configuration.getPendingExpiresAt(),
                configuration.getConfirmedAt(),
                configuration.getLastUsedAt(),
                remaining,
                configuration.isLocked(now),
                configuration.getLockedUntil());
    }

    private void verifyReauthentication(
            UUID userId,
            MfaConfiguration configuration,
            MfaFactor factor,
            String code,
            Instant now,
            User user,
            ClientRequest client) {
        if (configuration.isLocked(now)) {
            throw new MfaLockedException();
        }
        if (factor == MfaFactor.RECOVERY) {
            rateLimitService.checkRecoveryRedeemUser(userId);
            Optional<UUID> codeId = recoveryCodeService.findUsable(userId, code);
            if (codeId.isEmpty() || !recoveryCodeService.consume(codeId.get())) {
                registerConfigurationFailure(userId, configuration, now, user, client, "recovery_code_invalid");
                throw new MfaVerificationException();
            }
            configurationRepository.clearFailedAttempts(userId, now);
            auditService.record(
                    AuditEventType.MFA_RECOVERY_CODE_USED,
                    AuditOutcome.SUCCESS,
                    userId,
                    user.getEmail(),
                    client,
                    Map.of("context", "reauth"));
            return;
        }

        byte[] secret = decrypt(configuration);
        requireValidTotp(userId, configuration, secret, code, now, user, client);
    }

    private long requireValidTotp(
            UUID userId,
            MfaConfiguration configuration,
            byte[] secret,
            String code,
            Instant now,
            User user,
            ClientRequest client) {
        if (configuration.isLocked(now)) {
            throw new MfaLockedException();
        }

        OptionalLong matched = totpService.matchStep(secret, code, now);
        if (matched.isEmpty()) {
            registerConfigurationFailure(userId, configuration, now, user, client, "invalid_totp");
            throw new MfaVerificationException();
        }

        long step = matched.getAsLong();
        int accepted = configurationRepository.acceptTotpStep(userId, step, now);
        if (accepted != 1) {
            auditService.record(
                    AuditEventType.MFA_VERIFICATION_FAILED,
                    AuditOutcome.FAILURE,
                    userId,
                    user.getEmail(),
                    client,
                    Map.of("reason", "replay_or_stale_step"));
            throw new MfaVerificationException();
        }
        return step;
    }

    /**
     * Verifies a code against a pending enrollment. The replay guard cannot be applied
     * yet because the configuration is not enabled; the accepted step is instead recorded
     * atomically by {@link MfaConfigurationRepository#confirmIfPending}.
     */
    private long requireEnrollmentTotp(
            UUID userId,
            MfaConfiguration configuration,
            byte[] secret,
            String code,
            Instant now,
            User user,
            ClientRequest client) {
        if (configuration.isLocked(now)) {
            throw new MfaLockedException();
        }

        OptionalLong matched = totpService.matchStep(secret, code, now);
        if (matched.isEmpty()) {
            registerConfigurationFailure(userId, configuration, now, user, client, "invalid_totp");
            throw new MfaVerificationException();
        }
        return matched.getAsLong();
    }

    private void registerConfigurationFailure(
            UUID userId,
            MfaConfiguration configuration,
            Instant now,
            User user,
            ClientRequest client,
            String reason) {
        configurationRepository.registerFailedAttempt(
                userId, properties.maxAttempts(), now.plus(properties.lockDuration()), now);

        boolean locked = configuration.getFailedAttempts() + 1 >= properties.maxAttempts();
        auditService.record(
                AuditEventType.MFA_VERIFICATION_FAILED,
                AuditOutcome.FAILURE,
                userId,
                user.getEmail(),
                client,
                Map.of("reason", reason));
        if (locked) {
            auditService.record(
                    AuditEventType.MFA_LOCKED,
                    AuditOutcome.FAILURE,
                    userId,
                    user.getEmail(),
                    client,
                    Map.of("maxAttempts", properties.maxAttempts()));
        }
    }

    private void requirePassword(User user, String password, ClientRequest client) {
        boolean tooLong = password != null
                && password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES;
        if (password == null
                || password.isBlank()
                || tooLong
                || !passwordEncoder.matches(password, user.getPasswordHash())) {
            auditService.record(
                    AuditEventType.MFA_REAUTH_FAILED,
                    AuditOutcome.FAILURE,
                    user.getId(),
                    user.getEmail(),
                    client,
                    Map.of("reason", tooLong ? "password_too_long" : "invalid_password"));
            throw new InvalidCredentialsException();
        }
    }

    private byte[] decrypt(MfaConfiguration configuration) {
        return secretCipher.decrypt(
                configuration.getUserId(),
                configuration.getSecretKeyId(),
                configuration.getSecretCiphertext());
    }

    private User requireUser(UUID userId) {
        User user = userRepository.findById(userId).orElseThrow(MfaVerificationException::new);
        if (user.getStatus() != AccountStatus.ACTIVE) {
            throw new MfaVerificationException();
        }
        return user;
    }

    private void auditFailure(UUID userId, String email, String reason, ClientRequest client) {
        auditService.record(
                AuditEventType.MFA_VERIFICATION_FAILED,
                AuditOutcome.FAILURE,
                userId,
                email,
                client,
                Map.of("reason", reason));
    }
}
