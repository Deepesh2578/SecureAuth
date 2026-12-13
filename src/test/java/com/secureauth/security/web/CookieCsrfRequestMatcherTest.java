package com.secureauth.security.web;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class CookieCsrfRequestMatcherTest {

    private final CookieCsrfRequestMatcher matcher = new CookieCsrfRequestMatcher("sa_rt");

    @Test
    void protectsStateChangingRequestsWithoutBearerCredentials() {
        assertThat(matcher.matches(request("POST", null, false))).isTrue();
        assertThat(matcher.matches(request("PATCH", null, true))).isTrue();
        assertThat(matcher.matches(request("DELETE", null, false))).isTrue();
    }

    @Test
    void exemptsPureBearerRequests() {
        assertThat(matcher.matches(request("POST", "Bearer token", false))).isFalse();
        assertThat(matcher.matches(request("POST", "bearer token", false))).isFalse();
    }

    @Test
    void protectsBearersThatAlsoCarryTheRefreshCookie() {
        assertThat(matcher.matches(request("POST", "Bearer token", true))).isTrue();
    }

    @Test
    void ignoresSafeMethods() {
        assertThat(matcher.matches(request("GET", null, true))).isFalse();
        assertThat(matcher.matches(request("HEAD", null, true))).isFalse();
        assertThat(matcher.matches(request("OPTIONS", null, true))).isFalse();
    }

    private static MockHttpServletRequest request(String method, String authorization, boolean withCookie) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/api/v1/auth/refresh");
        if (authorization != null) {
            request.addHeader("Authorization", authorization);
        }
        if (withCookie) {
            request.setCookies(new Cookie("sa_rt", "refresh"));
        }
        return request;
    }
}
