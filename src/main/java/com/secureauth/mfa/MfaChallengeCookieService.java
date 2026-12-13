package com.secureauth.mfa;

import com.secureauth.config.properties.MfaProperties;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.Optional;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

/**
 * Builds the short-lived MFA challenge cookie. Like the refresh cookie it is HttpOnly,
 * path-scoped to the auth API, and Secure/SameSite-controlled by validated configuration.
 */
@Component
public class MfaChallengeCookieService {

    private final MfaProperties properties;

    public MfaChallengeCookieService(MfaProperties properties) {
        this.properties = properties;
    }

    public String cookieName() {
        return properties.cookieName();
    }

    public ResponseCookie issue(String rawTicket, Duration maxAge) {
        return base(rawTicket).maxAge(maxAge).build();
    }

    public ResponseCookie clear() {
        return base("").maxAge(Duration.ZERO).build();
    }

    public Optional<String> extract(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return Optional.empty();
        }
        for (Cookie cookie : cookies) {
            if (properties.cookieName().equals(cookie.getName())) {
                String value = cookie.getValue();
                return value == null || value.isBlank() ? Optional.empty() : Optional.of(value);
            }
        }
        return Optional.empty();
    }

    private ResponseCookie.ResponseCookieBuilder base(String value) {
        return ResponseCookie.from(properties.cookieName(), value)
                .httpOnly(true)
                .secure(properties.cookieSecure())
                .sameSite(properties.cookieSameSite())
                .path(properties.cookiePath());
    }
}
