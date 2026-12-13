package com.secureauth.security.web;

import com.secureauth.mfa.MfaChallenge;
import com.secureauth.mfa.MfaChallengeCookieService;
import com.secureauth.mfa.MfaChallengePrincipal;
import com.secureauth.mfa.MfaChallengePurpose;
import com.secureauth.mfa.MfaChallengeService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates requests that carry a valid MFA challenge cookie.
 *
 * <p>A challenge principal receives only {@code MFA_CHALLENGE} (login verification) or
 * {@code MFA_ENROLLMENT} (restricted administrator enrollment). Every other API route
 * explicitly rejects these authorities.</p>
 */
public class MfaChallengeAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(MfaChallengeAuthenticationFilter.class);

    /**
     * On these paths an ENROLL challenge must win over a Bearer token. The step-up
     * challenge, not the ordinary access token, is what authorizes enrollment.
     */
    private static final Set<String> ENROLLMENT_OPERATION_PATHS = Set.of(
            "/api/v1/auth/mfa/enroll",
            "/api/v1/auth/mfa/enroll/confirm");

    private final MfaChallengeService challengeService;
    private final MfaChallengeCookieService cookieService;
    private final Clock clock;

    public MfaChallengeAuthenticationFilter(
            MfaChallengeService challengeService,
            MfaChallengeCookieService cookieService,
            Clock clock) {
        this.challengeService = challengeService;
        this.cookieService = cookieService;
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        boolean bearerPresent = authorization != null
                && authorization.regionMatches(
                        true, 0, "Bearer ", 0, "Bearer ".length());

        Optional<String> rawTicket = cookieService.extract(request);
        Optional<MfaChallenge> challenge = rawTicket.flatMap(
                ticket -> challengeService.findUsable(ticket, clock.instant()));

        boolean enrollmentOperation =
                ENROLLMENT_OPERATION_PATHS.contains(request.getRequestURI());
        if (enrollmentOperation
                && challenge.isPresent()
                && challenge.get().getPurpose() == MfaChallengePurpose.ENROLL) {
            // Enrollment is authorized by the step-up challenge. Let it win even when the
            // browser also attached an ordinary access token.
            authenticate(challenge.get(), request);
            filterChain.doFilter(request, response);
            return;
        }

        // Elsewhere a bearer token takes precedence; do not let a lingering MFA cookie
        // shadow an otherwise fully authenticated request.
        if (SecurityContextHolder.getContext().getAuthentication() != null || bearerPresent) {
            filterChain.doFilter(request, response);
            return;
        }

        if (challenge.isEmpty()) {
            if (rawTicket.isPresent()) {
                log.debug("Rejected unusable MFA challenge");
                response.addHeader(HttpHeaders.SET_COOKIE, cookieService.clear().toString());
            }
            filterChain.doFilter(request, response);
            return;
        }

        authenticate(challenge.get(), request);
        filterChain.doFilter(request, response);
    }

    private void authenticate(MfaChallenge challenge, HttpServletRequest request) {
        String authority = challenge.getPurpose() == MfaChallengePurpose.ENROLL
                ? SecurityAuthorities.MFA_ENROLLMENT
                : SecurityAuthorities.MFA_CHALLENGE;
        MfaChallengePrincipal principal = new MfaChallengePrincipal(
                challenge.getUserId(), challenge.getId(), challenge.getPurpose(), challenge.getExpiresAt());

        UsernamePasswordAuthenticationToken authentication =
                UsernamePasswordAuthenticationToken.authenticated(
                        principal, null, List.of(new SimpleGrantedAuthority(authority)));
        authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authentication);
    }
}
