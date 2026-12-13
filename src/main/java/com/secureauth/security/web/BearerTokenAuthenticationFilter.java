package com.secureauth.security.web;

import com.secureauth.security.jwt.AccessTokenClaims;
import com.secureauth.security.jwt.InvalidTokenException;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.security.revocation.RevocationStore;
import com.secureauth.security.revocation.RevocationStoreUnavailableException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates {@code Authorization: Bearer <jwt>} requests.
 *
 * <p>Invalid, expired, or revoked tokens are left unauthenticated so the configured
 * entry point can produce a uniform 401. Revocation-store outages are fail-closed by
 * default and surface as 503 rather than silently accepting an unverifiable token.</p>
 */
public class BearerTokenAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(BearerTokenAuthenticationFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;
    private final RevocationStore revocationStore;

    public BearerTokenAuthenticationFilter(JwtService jwtService, RevocationStore revocationStore) {
        this.jwtService = jwtService;
        this.revocationStore = revocationStore;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authorization == null
                || !authorization.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())
                || SecurityContextHolder.getContext().getAuthentication() != null) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = authorization.substring(BEARER_PREFIX.length()).trim();
        if (token.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            AccessTokenClaims claims = jwtService.parseAccessToken(token);
            if (revocationStore.isRevoked(claims.tokenId(), claims.sessionId())) {
                log.debug("Rejected revoked access token");
                filterChain.doFilter(request, response);
                return;
            }

            AuthenticatedUser principal = new AuthenticatedUser(
                    claims.userId(),
                    claims.sessionId(),
                    claims.tokenId(),
                    claims.roles(),
                    claims.mfaAuthenticated(),
                    claims.expiresAt());

            UsernamePasswordAuthenticationToken authentication =
                    UsernamePasswordAuthenticationToken.authenticated(
                            principal,
                            null,
                            SecurityAuthorities.from(claims.roles(), claims.mfaAuthenticated()));
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(authentication);
        } catch (InvalidTokenException ex) {
            log.debug("Rejected invalid access token: {}", ex.getMessage());
        } catch (RevocationStoreUnavailableException ex) {
            SecurityContextHolder.clearContext();
            request.setAttribute(
                    RestAuthenticationEntryPoint.REVOCATION_UNAVAILABLE_ATTRIBUTE, Boolean.TRUE);
            log.warn("Revocation store unavailable; failing closed", ex);
        }

        filterChain.doFilter(request, response);
    }
}
