package com.secureauth.auth;

import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.common.ClientRequest;
import com.secureauth.common.EmailNormalizer;
import com.secureauth.config.properties.AuthProperties;
import com.secureauth.exception.InvalidCredentialsException;
import com.secureauth.mfa.IssuedChallenge;
import com.secureauth.mfa.MfaChallengePurpose;
import com.secureauth.mfa.MfaChallengeService;
import com.secureauth.mfa.MfaConfigurationRepository;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.token.IssuedTokens;
import com.secureauth.token.RefreshTokenException;
import com.secureauth.token.RefreshTokenService;
import com.secureauth.user.AccountStatus;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Password authentication and session creation.
 *
 * <p>All credential failures return the same 401. Unknown accounts still perform a BCrypt
 * comparison against a dummy hash; locked and disabled accounts still verify the supplied
 * password so response timing does not become an account oracle.</p>
 *
 * <p>A valid password never yields tokens for an MFA-enabled account or an administrator.
 * Instead a short-lived challenge is issued and only the MFA endpoints are reachable.</p>
 */
@Service
public class AuthenticationService {

    private static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final MfaConfigurationRepository mfaConfigurationRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthProperties authProperties;
    private final MfaChallengeService mfaChallengeService;
    private final RefreshTokenService refreshTokenService;
    private final AuthRateLimitService rateLimitService;
    private final AuditService auditService;
    private final Clock clock;
    private final String dummyPasswordHash;

    public AuthenticationService(
            UserRepository userRepository,
            UserRoleRepository userRoleRepository,
            MfaConfigurationRepository mfaConfigurationRepository,
            PasswordEncoder passwordEncoder,
            AuthProperties authProperties,
            MfaChallengeService mfaChallengeService,
            RefreshTokenService refreshTokenService,
            AuthRateLimitService rateLimitService,
            AuditService auditService,
            Clock clock) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.mfaConfigurationRepository = mfaConfigurationRepository;
        this.passwordEncoder = passwordEncoder;
        this.authProperties = authProperties;
        this.mfaChallengeService = mfaChallengeService;
        this.refreshTokenService = refreshTokenService;
        this.rateLimitService = rateLimitService;
        this.auditService = auditService;
        this.clock = clock;
        this.dummyPasswordHash = passwordEncoder.encode("dummy-" + UUID.randomUUID());
    }

    public LoginResult login(LoginRequest request, ClientRequest client) {
        rateLimitService.checkLoginIp(client.rateLimitIp());

        String email = EmailNormalizer.normalizeOptional(request.email()).orElse(null);
        if (email == null) {
            performDummyMatch(request.password());
            auditFailure(null, null, "invalid_email", client);
            throw new InvalidCredentialsException();
        }
        rateLimitService.checkLoginAccount(email);

        if (request.password().getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            performDummyMatch(request.password());
            auditFailure(null, email, "password_too_long", client);
            throw new InvalidCredentialsException();
        }

        Instant now = clock.instant();
        User user = userRepository.findByEmailIgnoreCase(email).orElse(null);
        if (user == null) {
            performDummyMatch(request.password());
            auditFailure(null, email, "unknown_account", client);
            throw new InvalidCredentialsException();
        }

        if (user.getLockedUntil() != null && !user.getLockedUntil().isAfter(now)) {
            userRepository.clearExpiredLock(user.getId(), now);
            user = userRepository.findById(user.getId()).orElse(null);
            if (user == null) {
                performDummyMatch(request.password());
                auditFailure(null, email, "unknown_account", client);
                throw new InvalidCredentialsException();
            }
        }

        boolean passwordMatches =
                passwordEncoder.matches(request.password(), user.getPasswordHash());
        boolean locked = user.getLockedUntil() != null && user.getLockedUntil().isAfter(now);
        boolean active = user.getStatus() == AccountStatus.ACTIVE;

        if (!active) {
            auditFailure(user.getId(), email, "account_not_active", client);
            throw new InvalidCredentialsException();
        }
        if (locked) {
            auditFailure(user.getId(), email, "account_locked", client);
            throw new InvalidCredentialsException();
        }
        if (!passwordMatches) {
            handleBadPassword(user.getId(), email, now, client);
            throw new InvalidCredentialsException();
        }

        return startAuthenticatedSession(user, email, now, client);
    }

    private LoginResult startAuthenticatedSession(
            User user, String email, Instant now, ClientRequest client) {
        List<String> roles = userRoleRepository.findRoleNamesByUserId(user.getId());
        boolean mfaEnrolled =
                mfaConfigurationRepository.existsByUserIdAndEnabledTrue(user.getId());
        boolean administrator = roles.contains(JwtService.ROLE_ADMIN);

        if (administrator && !mfaEnrolled) {
            userRepository.clearFailedLogins(user.getId());
            return challenge(user.getId(), MfaChallengePurpose.ENROLL, email, "enrollment_required", client);
        }
        if (mfaEnrolled) {
            userRepository.clearFailedLogins(user.getId());
            return challenge(user.getId(), MfaChallengePurpose.LOGIN, email, "mfa_required", client);
        }

        IssuedTokens tokens;
        try {
            tokens = refreshTokenService.startSession(
                    user.getId(), false, client.ipAddress(), client.userAgent());
        } catch (RefreshTokenException ex) {
            if (ex.getReason() == RefreshTokenException.Reason.MFA_REQUIRED) {
                userRepository.clearFailedLogins(user.getId());
                return challenge(
                        user.getId(), MfaChallengePurpose.ENROLL, email, "enrollment_required", client);
            }
            auditFailure(user.getId(), email, "session_rejected", client);
            throw new InvalidCredentialsException();
        }

        auditService.record(
                AuditEventType.LOGIN_SUCCEEDED,
                AuditOutcome.SUCCESS,
                user.getId(),
                email,
                client,
                Map.of(
                        "sessionId", tokens.sessionId().toString(),
                        "mfaAuthenticated", tokens.mfaAuthenticated()));
        return LoginResult.authenticated(tokens);
    }

    private LoginResult challenge(
            UUID userId,
            MfaChallengePurpose purpose,
            String email,
            String reason,
            ClientRequest client) {
        IssuedChallenge challenge = mfaChallengeService.create(userId, purpose, client);

        boolean enrollment = purpose == MfaChallengePurpose.ENROLL;
        auditService.record(
                enrollment
                        ? AuditEventType.LOGIN_MFA_ENROLLMENT_REQUIRED
                        : AuditEventType.LOGIN_MFA_REQUIRED,
                AuditOutcome.FAILURE,
                userId,
                email,
                client,
                Map.of("reason", reason));
        auditService.record(
                AuditEventType.MFA_CHALLENGE_ISSUED,
                AuditOutcome.SUCCESS,
                userId,
                email,
                client,
                Map.of("purpose", purpose.name()));
        return LoginResult.challenge(challenge);
    }

    private void handleBadPassword(
            UUID userId, String email, Instant now, ClientRequest client) {
        userRepository.registerFailedLogin(
                userId,
                authProperties.failedLoginMaxAttempts(),
                now.plus(authProperties.failedLoginLockDuration()));

        User updated = userRepository.findById(userId).orElse(null);
        boolean newlyLocked = updated != null
                && updated.getLockedUntil() != null
                && updated.getLockedUntil().isAfter(now);

        auditFailure(
                userId,
                email,
                newlyLocked ? "invalid_password_lockout" : "invalid_password",
                client);
        if (newlyLocked) {
            auditService.record(
                    AuditEventType.ACCOUNT_LOCKED,
                    AuditOutcome.FAILURE,
                    userId,
                    email,
                    client,
                    Map.of("maxAttempts", authProperties.failedLoginMaxAttempts()));
        }
    }

    private void performDummyMatch(String password) {
        // BCrypt rejects inputs above 72 bytes. Use a fixed safe value for oversized
        // candidates so the dummy comparison still has the same cost without a 500.
        String candidate = password != null
                && password.getBytes(StandardCharsets.UTF_8).length <= BCRYPT_MAX_BYTES
                ? password
                : "dummy-overlong-password";
        passwordEncoder.matches(candidate, dummyPasswordHash);
    }

    private void auditFailure(
            UUID userId, String email, String reason, ClientRequest client) {
        auditService.record(
                AuditEventType.LOGIN_FAILED,
                AuditOutcome.FAILURE,
                userId,
                email,
                client,
                Map.of("reason", reason));
    }
}
