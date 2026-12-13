package com.secureauth.auth;

import com.secureauth.audit.AuditEventType;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.audit.AuditService;
import com.secureauth.common.ClientRequest;
import com.secureauth.common.ClientRequestFactory;
import com.secureauth.mfa.MfaChallengeCookieService;
import com.secureauth.mfa.MfaChallengePurpose;
import com.secureauth.security.revocation.RevocationStoreUnavailableException;
import com.secureauth.security.web.AuthenticatedUser;
import com.secureauth.token.IssuedTokens;
import com.secureauth.token.RefreshCookieService;
import com.secureauth.token.RefreshTokenException;
import com.secureauth.token.RefreshTokenService;
import com.secureauth.token.RevocationReason;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Authentication API. Access tokens are returned in the body; refresh tokens are only
 * ever placed in the hardened HttpOnly cookie.
 */
@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication", description = "Registration, login, refresh, logout, and session information")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    static final String REGISTRATION_MESSAGE =
            "If the email address can be registered, the account has been created.";

    private final RegistrationService registrationService;
    private final AuthenticationService authenticationService;
    private final RefreshTokenService refreshTokenService;
    private final RefreshCookieService refreshCookieService;
    private final MfaChallengeCookieService mfaChallengeCookieService;
    private final AuthRateLimitService rateLimitService;
    private final AuditService auditService;
    private final ClientRequestFactory clientRequestFactory;
    private final Clock clock;

    public AuthController(
            RegistrationService registrationService,
            AuthenticationService authenticationService,
            RefreshTokenService refreshTokenService,
            RefreshCookieService refreshCookieService,
            MfaChallengeCookieService mfaChallengeCookieService,
            AuthRateLimitService rateLimitService,
            AuditService auditService,
            ClientRequestFactory clientRequestFactory,
            Clock clock) {
        this.registrationService = registrationService;
        this.authenticationService = authenticationService;
        this.refreshTokenService = refreshTokenService;
        this.refreshCookieService = refreshCookieService;
        this.mfaChallengeCookieService = mfaChallengeCookieService;
        this.rateLimitService = rateLimitService;
        this.auditService = auditService;
        this.clientRequestFactory = clientRequestFactory;
        this.clock = clock;
    }

    @Operation(summary = "Register an account",
            description = "Returns the same accepted response for new and duplicate addresses.")
    @PostMapping("/register")
    public ResponseEntity<RegistrationResponse> register(
            @Valid @RequestBody RegisterRequest request, HttpServletRequest httpRequest) {
        registrationService.register(request, clientRequestFactory.from(httpRequest));
        return ResponseEntity.status(HttpStatus.ACCEPTED)
                .cacheControl(CacheControl.noStore())
                .body(new RegistrationResponse(REGISTRATION_MESSAGE));
    }

    @Operation(summary = "Authenticate with email and password",
            description = "Returns an access token and refresh cookie, or an MFA challenge.")
    @PostMapping("/login")
    public ResponseEntity<?> login(
            @Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        ClientRequest client = clientRequestFactory.from(httpRequest);
        LoginResult result = authenticationService.login(request, client);
        if (result.challengeRequired()) {
            return mfaChallengeProblem(result, httpRequest);
        }
        IssuedTokens tokens = result.tokens();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE,
                        refreshCookieService.issue(tokens.refreshToken()).toString())
                .body(tokenBody(tokens));
    }

    @Operation(summary = "Rotate the refresh session",
            description = "Uses the HttpOnly refresh cookie and returns a new access token and refresh cookie.")
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(HttpServletRequest httpRequest) {
        ClientRequest client = clientRequestFactory.from(httpRequest);
        String rawRefreshToken = refreshCookieService.extract(httpRequest).orElse(null);
        if (rawRefreshToken == null) {
            return sessionProblem(
                    HttpStatus.UNAUTHORIZED,
                    "session_invalid",
                    "Refresh session is not valid",
                    httpRequest);
        }

        try {
            rateLimitService.checkRefresh(rawRefreshToken);
            IssuedTokens tokens = refreshTokenService.rotate(
                    rawRefreshToken, client.ipAddress(), client.userAgent());
            return ResponseEntity.ok()
                    .cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.SET_COOKIE,
                            refreshCookieService.issue(tokens.refreshToken()).toString())
                    .body(tokenBody(tokens));
        } catch (RefreshTokenException ex) {
            String eventType = ex.getReason() == RefreshTokenException.Reason.REUSE_DETECTED
                    ? AuditEventType.TOKEN_REUSE_DETECTED
                    : AuditEventType.REFRESH_REJECTED;
            auditService.record(
                    eventType,
                    AuditOutcome.FAILURE,
                    null,
                    null,
                    client,
                    Map.of("reason", ex.getReason().name().toLowerCase(Locale.ROOT)));

            if (ex.getReason() == RefreshTokenException.Reason.CONCURRENT_ROTATION) {
                // Another request already rotated this token. Another tab may have just set a
                // fresh cookie, so this response must not clear it.
                return refreshInProgressProblem(httpRequest);
            }

            boolean mfaRequired = ex.getReason() == RefreshTokenException.Reason.MFA_REQUIRED;
            return sessionProblem(
                    mfaRequired ? HttpStatus.FORBIDDEN : HttpStatus.UNAUTHORIZED,
                    mfaRequired ? "mfa_required" : "session_invalid",
                    "Refresh session is not valid",
                    httpRequest);
        }
    }

    @Operation(summary = "Log out", description = "Revokes the refresh session and clears authentication cookies.")
    @PostMapping("/logout")
    public ResponseEntity<?> logout(
            HttpServletRequest httpRequest, Authentication authentication) {
        ClientRequest client = clientRequestFactory.from(httpRequest);
        UUID userId = authentication != null
                && authentication.getPrincipal() instanceof AuthenticatedUser user
                ? user.userId()
                : null;

        Optional<UUID> revokedSession = Optional.empty();
        try {
            String rawRefreshToken = refreshCookieService.extract(httpRequest).orElse(null);
            if (rawRefreshToken != null) {
                revokedSession = refreshTokenService.revokeSessionByToken(
                        rawRefreshToken, RevocationReason.USER_LOGOUT);
            }

            if (revokedSession.isEmpty()
                    && authentication != null
                    && authentication.getPrincipal() instanceof AuthenticatedUser user) {
                if (refreshTokenService.revokeSession(user.sessionId(), RevocationReason.USER_LOGOUT)) {
                    revokedSession = Optional.of(user.sessionId());
                }
            }
        } catch (RevocationStoreUnavailableException ex) {
            // The refresh family was revoked in the database, but the access-token
            // revocation key could not be persisted. Never report logout as successful.
            log.error("Logout could not persist access-token revocation", ex);
            auditService.record(
                    AuditEventType.LOGOUT,
                    AuditOutcome.FAILURE,
                    userId,
                    null,
                    client,
                    Map.of("reason", "revocation_unavailable"));
            return logoutRevocationUnavailable(httpRequest);
        }

        if (revokedSession.isPresent()) {
            auditService.record(
                    AuditEventType.LOGOUT,
                    AuditOutcome.SUCCESS,
                    userId,
                    null,
                    client,
                    Map.of("sessionId", revokedSession.get().toString()));
        }

        return ResponseEntity.noContent()
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookieService.clear().toString(),
                        mfaChallengeCookieService.clear().toString())
                .build();
    }

    @Operation(summary = "Current session", security = @SecurityRequirement(name = "bearerAuth"))
    @GetMapping("/me")
    public ResponseEntity<CurrentUserResponse> me(Authentication authentication) {
        AuthenticatedUser user = (AuthenticatedUser) authentication.getPrincipal();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new CurrentUserResponse(
                        user.userId(),
                        user.sessionId(),
                        user.roles(),
                        user.mfaAuthenticated(),
                        user.expiresAt()));
    }

    private AuthTokenResponse tokenBody(IssuedTokens tokens) {
        return AuthTokenResponse.from(tokens, clock);
    }

    private ResponseEntity<ProblemDetail> mfaChallengeProblem(
            LoginResult result, HttpServletRequest request) {
        boolean enrollment = result.challengePurpose() == MfaChallengePurpose.ENROLL;
        String code = enrollment ? "mfa_enrollment_required" : "mfa_required";
        String detail = enrollment
                ? "Multi-factor authentication enrollment is required for this account"
                : "Multi-factor authentication is required for this account";

        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, detail);
        problem.setTitle(HttpStatus.FORBIDDEN.getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", code);
        problem.setProperty("methods", enrollment ? List.of("totp") : List.of("totp", "recovery"));
        problem.setProperty("expiresAt", result.challengeExpiresAt());

        Duration maxAge = Duration.between(clock.instant(), result.challengeExpiresAt());
        if (maxAge.isNegative() || maxAge.isZero()) {
            maxAge = Duration.ofSeconds(1);
        }

        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .cacheControl(CacheControl.noStore())
                .header(
                        HttpHeaders.SET_COOKIE,
                        mfaChallengeCookieService.issue(result.challengeTicket(), maxAge).toString())
                .body(problem);
    }

    private ResponseEntity<ProblemDetail> sessionProblem(
            HttpStatus status, String code, String detail, HttpServletRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        problem.setTitle(status.getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", code);
        return ResponseEntity.status(status)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, refreshCookieService.clear().toString())
                .body(problem);
    }

    private ResponseEntity<ProblemDetail> refreshInProgressProblem(HttpServletRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                HttpStatus.CONFLICT, "Refresh is already in progress");
        problem.setTitle(HttpStatus.CONFLICT.getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", "refresh_in_progress");
        // Deliberately no Set-Cookie: the concurrent winner may already have installed a
        // rotated refresh cookie, and this losing response must not clear it.
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.RETRY_AFTER, "1")
                .body(problem);
    }

    private ResponseEntity<ProblemDetail> logoutRevocationUnavailable(HttpServletRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                HttpStatus.SERVICE_UNAVAILABLE, "Sign-out could not be fully completed");
        problem.setTitle(HttpStatus.SERVICE_UNAVAILABLE.getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", "revocation_unavailable");
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.RETRY_AFTER, "5")
                .header(
                        HttpHeaders.SET_COOKIE,
                        refreshCookieService.clear().toString(),
                        mfaChallengeCookieService.clear().toString())
                .body(problem);
    }
}
