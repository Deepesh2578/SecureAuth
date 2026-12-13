package com.secureauth.security.web;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.http.HttpHeaders;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * CSRF applies to cookie-authenticated state-changing requests. Pure bearer-token
 * requests are not vulnerable to browser-driven CSRF because the credential is never
 * attached automatically. The presence of either the refresh cookie or the MFA challenge
 * cookie makes a request cookie-bearing.
 */
public final class CookieCsrfRequestMatcher implements RequestMatcher {

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "TRACE", "OPTIONS");
    private static final String BEARER_PREFIX = "Bearer ";

    private final Set<String> authCookieNames;

    public CookieCsrfRequestMatcher(String... authCookieNames) {
        this.authCookieNames = Arrays.stream(authCookieNames)
                .filter(name -> name != null && !name.isBlank())
                .collect(Collectors.toUnmodifiableSet());
    }

    @Override
    public boolean matches(HttpServletRequest request) {
        if (SAFE_METHODS.contains(request.getMethod().toUpperCase(Locale.ROOT))) {
            return false;
        }

        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        boolean bearerOnly = authorization != null
                && authorization.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())
                && !hasAuthCookie(request);
        return !bearerOnly;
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
}
