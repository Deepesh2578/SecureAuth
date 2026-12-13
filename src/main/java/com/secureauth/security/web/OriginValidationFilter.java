package com.secureauth.security.web;

import com.secureauth.config.properties.AuthProperties;
import com.secureauth.config.properties.CorsProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Rejects state-changing requests whose browser origin is unknown or not allow-listed.
 * Cookie-bearing state-changing requests must present an allowed {@code Origin} (or a
 * same-origin {@code Referer}); this is a defence-in-depth complement to CSRF tokens.
 *
 * <p>Both the refresh cookie and the MFA challenge cookie count as browser credentials.
 * </p>
 */
public class OriginValidationFilter extends OncePerRequestFilter {

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "TRACE", "OPTIONS");

    private final Set<String> allowedOrigins;
    private final Set<String> authCookieNames;

    public OriginValidationFilter(CorsProperties corsProperties, AuthProperties authProperties) {
        this(corsProperties, authProperties.refreshCookieName());
    }

    public OriginValidationFilter(CorsProperties corsProperties, String... authCookieNames) {
        this.allowedOrigins = corsProperties.allowedOrigins().stream()
                .map(OriginValidationFilter::normalize)
                .collect(Collectors.toUnmodifiableSet());
        this.authCookieNames = Arrays.stream(authCookieNames)
                .filter(name -> name != null && !name.isBlank())
                .collect(Collectors.toUnmodifiableSet());
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (SAFE_METHODS.contains(request.getMethod().toUpperCase(Locale.ROOT))) {
            filterChain.doFilter(request, response);
            return;
        }

        String origin = request.getHeader(HttpHeaders.ORIGIN);
        if (origin == null || origin.isBlank()) {
            origin = originFromReferer(request.getHeader(HttpHeaders.REFERER));
        }

        if (origin != null) {
            if (!isAllowed(origin)) {
                reject(response);
                return;
            }
            filterChain.doFilter(request, response);
            return;
        }

        if (hasAuthCookie(request)) {
            reject(response);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean isAllowed(String origin) {
        if (origin.isBlank()) {
            return false;
        }
        return allowedOrigins.contains(normalize(origin));
    }

    private static String originFromReferer(String referer) {
        if (referer == null || referer.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(referer);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null
                    || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
                return "";
            }
            int port = uri.getPort();
            return scheme.toLowerCase(Locale.ROOT) + "://" + host.toLowerCase(Locale.ROOT)
                    + (port == -1 ? "" : ":" + port);
        } catch (IllegalArgumentException ex) {
            return "";
        }
    }

    private static String normalize(String origin) {
        String normalized = origin.trim().toLowerCase(Locale.ROOT);
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    private boolean hasAuthCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return false;
        }
        for (Cookie cookie : cookies) {
            if (authCookieNames.contains(cookie.getName())) {
                return true;
            }
        }
        return false;
    }

    private static void reject(HttpServletResponse response) throws IOException {
        SecurityProblemWriter.write(
                response, HttpStatus.FORBIDDEN.value(), "Forbidden", "Request origin is not allowed");
    }
}
