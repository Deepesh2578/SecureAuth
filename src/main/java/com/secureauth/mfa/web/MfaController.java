package com.secureauth.mfa.web;

import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.auth.AuthTokenResponse;
import com.secureauth.common.ClientRequest;
import com.secureauth.common.ClientRequestFactory;
import com.secureauth.exception.MfaChallengeInvalidException;
import com.secureauth.mfa.IssuedChallenge;
import com.secureauth.mfa.MfaChallengeCookieService;
import com.secureauth.mfa.MfaChallengePrincipal;
import com.secureauth.mfa.MfaChallengePurpose;
import com.secureauth.mfa.MfaConfirmation;
import com.secureauth.mfa.MfaEnrollment;
import com.secureauth.mfa.MfaManagementService;
import com.secureauth.mfa.MfaStatus;
import com.secureauth.security.web.AuthenticatedUser;
import com.secureauth.token.IssuedTokens;
import com.secureauth.token.RefreshCookieService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * MFA enrollment, login verification, recovery, and management endpoints.
 *
 * <p>Login challenges can only reach {@code verify}/{@code recovery}; enrollment
 * challenges can only reach {@code enroll}/{@code enroll/confirm}. An authenticated user
 * must first pass a password step-up at {@code enroll/reauth} to obtain an enrollment
 * challenge, so an access token alone cannot bind MFA to an account. This is enforced by
 * the security filter chain, not by request data.</p>
 */
@RestController
@RequestMapping("/api/v1/auth/mfa")
@Tag(name = "Multi-factor authentication", description = "TOTP enrollment, challenge verification, recovery, and management")
public class MfaController {

    private final MfaManagementService mfaManagementService;
    private final MfaChallengeCookieService mfaCookieService;
    private final RefreshCookieService refreshCookieService;
    private final ClientRequestFactory clientRequestFactory;
    private final AuditService auditService;
    private final Clock clock;

    public MfaController(
            MfaManagementService mfaManagementService,
            MfaChallengeCookieService mfaCookieService,
            RefreshCookieService refreshCookieService,
            ClientRequestFactory clientRequestFactory,
            AuditService auditService,
            Clock clock) {
        this.mfaManagementService = mfaManagementService;
        this.mfaCookieService = mfaCookieService;
        this.refreshCookieService = refreshCookieService;
        this.clientRequestFactory = clientRequestFactory;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Operation(summary = "Verify a TOTP challenge")
    @PostMapping("/verify")
    public ResponseEntity<AuthTokenResponse> verifyTotp(
            @Valid @RequestBody MfaCodeRequest body,
            Authentication authentication,
            HttpServletRequest request) {
        requireChallenge(authentication);
        String ticket = requireTicket(request);
        IssuedTokens tokens = mfaManagementService.verifyTotp(
                ticket, body.code(), clientRequestFactory.from(request));
        return mfaSessionResponse(tokens);
    }

    @Operation(summary = "Redeem a recovery code")
    @PostMapping("/recovery")
    public ResponseEntity<AuthTokenResponse> verifyRecovery(
            @Valid @RequestBody MfaCodeRequest body,
            Authentication authentication,
            HttpServletRequest request) {
        requireChallenge(authentication);
        String ticket = requireTicket(request);
        IssuedTokens tokens = mfaManagementService.verifyRecovery(
                ticket, body.code(), clientRequestFactory.from(request));
        return mfaSessionResponse(tokens);
    }

    @Operation(
            summary = "Re-authenticate to start TOTP enrollment",
            security = @SecurityRequirement(name = "bearerAuth"))
    @PostMapping("/enroll/reauth")
    public ResponseEntity<Void> reauthenticateEnrollment(
            @Valid @RequestBody MfaEnrollReauthRequest body,
            Authentication authentication,
            HttpServletRequest request) {
        UUID userId = resolveAccessTokenUserId(authentication);
        IssuedChallenge challenge = mfaManagementService.reauthenticateForEnrollment(
                userId, body.password(), clientRequestFactory.from(request));
        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        mfaCookieService
                                .issue(challenge.ticket(), remaining(challenge.expiresAt()))
                                .toString())
                .build();
    }

    @Operation(summary = "Start TOTP enrollment")
    @PostMapping("/enroll")
    public ResponseEntity<MfaEnrollment> enroll(
            Authentication authentication, HttpServletRequest request) {
        MfaChallengePrincipal principal = requireEnrollmentChallenge(authentication);
        MfaEnrollment enrollment = mfaManagementService.enroll(
                principal.userId(), clientRequestFactory.from(request));
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(enrollment);
    }

    @Operation(summary = "Confirm TOTP enrollment")
    @PostMapping("/enroll/confirm")
    public ResponseEntity<MfaConfirmationResponse> confirmEnrollment(
            @Valid @RequestBody MfaCodeRequest body,
            Authentication authentication,
            HttpServletRequest request) {
        MfaChallengePrincipal principal = requireEnrollmentChallenge(authentication);
        ClientRequest client = clientRequestFactory.from(request);
        MfaConfirmation confirmation = mfaManagementService.confirm(
                principal.userId(), principal.challengeId(), body.code(), client);

        // This runs after the confirmation transaction has committed. If the transaction
        // rolls back, no completed-enrollment event is recorded.
        auditService.record(
                AuditEventType.MFA_ENROLLED,
                AuditOutcome.SUCCESS,
                principal.userId(),
                confirmation.actorEmail(),
                client,
                Map.of("sessionId", confirmation.tokens().sessionId().toString()));

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookieService
                                .issue(confirmation.tokens().refreshToken())
                                .toString(),
                        mfaCookieService.clear().toString())
                .body(new MfaConfirmationResponse(
                        confirmation.recoveryCodes(),
                        AuthTokenResponse.from(confirmation.tokens(), clock)));
    }

    @Operation(summary = "Get MFA status", security = @SecurityRequirement(name = "bearerAuth"))
    @GetMapping
    public ResponseEntity<MfaStatus> status(Authentication authentication) {
        UUID userId = resolveUserId(authentication);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(mfaManagementService.status(userId));
    }

    @Operation(summary = "Disable MFA", security = @SecurityRequirement(name = "bearerAuth"))
    @PostMapping("/disable")
    public ResponseEntity<Void> disable(
            @Valid @RequestBody MfaReauthRequest body,
            Authentication authentication,
            HttpServletRequest request) {
        UUID userId = resolveUserId(authentication);
        mfaManagementService.disable(
                userId,
                body.password(),
                body.factor(),
                body.code(),
                clientRequestFactory.from(request));
        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookieService.clear().toString(),
                        mfaCookieService.clear().toString())
                .build();
    }

    @Operation(summary = "Regenerate recovery codes", security = @SecurityRequirement(name = "bearerAuth"))
    @PostMapping("/recovery-codes/regenerate")
    public ResponseEntity<MfaRecoveryCodesResponse> regenerateRecoveryCodes(
            @Valid @RequestBody MfaReauthRequest body,
            Authentication authentication,
            HttpServletRequest request) {
        UUID userId = resolveUserId(authentication);
        List<String> codes = mfaManagementService.regenerateRecoveryCodes(
                userId,
                body.password(),
                body.factor(),
                body.code(),
                clientRequestFactory.from(request));
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new MfaRecoveryCodesResponse(codes));
    }

    private ResponseEntity<AuthTokenResponse> mfaSessionResponse(IssuedTokens tokens) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookieService.issue(tokens.refreshToken()).toString(),
                        mfaCookieService.clear().toString())
                .body(AuthTokenResponse.from(tokens, clock));
    }

    private MfaChallengePrincipal requireChallenge(Authentication authentication) {
        if (authentication != null
                && authentication.getPrincipal() instanceof MfaChallengePrincipal principal) {
            return principal;
        }
        throw new MfaChallengeInvalidException();
    }

    private String requireTicket(HttpServletRequest request) {
        return mfaCookieService.extract(request).orElseThrow(MfaChallengeInvalidException::new);
    }

    /**
     * Enrollment operations are bound to a short-lived ENROLL challenge. A bare access
     * token is never sufficient to start or confirm enrollment.
     */
    private MfaChallengePrincipal requireEnrollmentChallenge(Authentication authentication) {
        if (authentication != null
                && authentication.getPrincipal() instanceof MfaChallengePrincipal principal
                && principal.purpose() == MfaChallengePurpose.ENROLL) {
            return principal;
        }
        throw new MfaChallengeInvalidException();
    }

    private UUID resolveAccessTokenUserId(Authentication authentication) {
        if (authentication != null
                && authentication.getPrincipal() instanceof AuthenticatedUser user) {
            return user.userId();
        }
        throw new MfaChallengeInvalidException();
    }

    private Duration remaining(Instant expiresAt) {
        Duration maxAge = Duration.between(clock.instant(), expiresAt);
        return maxAge.isNegative() || maxAge.isZero() ? Duration.ofSeconds(1) : maxAge;
    }

    private UUID resolveUserId(Authentication authentication) {
        if (authentication == null) {
            throw new MfaChallengeInvalidException();
        }
        if (authentication.getPrincipal() instanceof MfaChallengePrincipal principal) {
            return principal.userId();
        }
        if (authentication.getPrincipal() instanceof AuthenticatedUser user) {
            return user.userId();
        }
        throw new MfaChallengeInvalidException();
    }
}
