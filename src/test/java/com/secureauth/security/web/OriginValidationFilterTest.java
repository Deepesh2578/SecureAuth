package com.secureauth.security.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.secureauth.config.properties.AuthProperties;
import com.secureauth.config.properties.CorsProperties;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class OriginValidationFilterTest {

    private static final String ALLOWED = "https://app.example.com";

    private final OriginValidationFilter filter = new OriginValidationFilter(
            new CorsProperties(List.of(ALLOWED)),
            new AuthProperties(
                    Duration.ofDays(30),
                    Duration.ofDays(90),
                    Duration.ofSeconds(10),
                    12,
                    12,
                    64,
                    5,
                    Duration.ofMinutes(15),
                    "sa_rt",
                    false,
                    "Strict",
                    "/api/v1/auth"));

    @Test
    void allowsStateChangingRequestFromAllowedOrigin() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Origin", ALLOWED);

        assertThat(run(request).invoked()).isTrue();
    }

    @Test
    void allowsOriginWithTrailingSlashAfterNormalization() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Origin", ALLOWED + "/");

        assertThat(run(request).invoked()).isTrue();
    }

    @Test
    void rejectsUnknownOrigin() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Origin", "https://evil.example.com");

        Result result = run(request);

        assertThat(result.invoked()).isFalse();
        assertThat(result.response().getStatus()).isEqualTo(403);
        assertThat(result.response().getContentType()).startsWith("application/problem+json");
    }

    @Test
    void acceptsAllowedRefererWhenOriginIsAbsent() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Referer", ALLOWED + "/settings");

        assertThat(run(request).invoked()).isTrue();
    }

    @Test
    void rejectsUnknownReferer() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Referer", "https://evil.example.com/settings");

        assertThat(run(request).invoked()).isFalse();
    }

    @Test
    void rejectsCookieBearingRequestWithoutOriginOrReferer() throws Exception {
        MockHttpServletRequest request = post();
        request.setCookies(new Cookie("sa_rt", "refresh"));

        assertThat(run(request).invoked()).isFalse();
    }

    @Test
    void allowsBearerRequestWithoutBrowserOrigin() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Authorization", "Bearer token");

        assertThat(run(request).invoked()).isTrue();
    }

    @Test
    void ignoresSafeMethods() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/me");
        request.addHeader("Origin", "https://evil.example.com");

        assertThat(run(request).invoked()).isTrue();
    }

    @Test
    void rejectsMalformedOrigin() throws Exception {
        MockHttpServletRequest request = post();
        request.addHeader("Origin", "not a valid origin");

        assertThat(run(request).invoked()).isFalse();
    }

    private static MockHttpServletRequest post() {
        return new MockHttpServletRequest("POST", "/api/v1/auth/refresh");
    }

    private Result run(MockHttpServletRequest request) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        return new Result(chain.getRequest() != null, response);
    }

    private record Result(boolean invoked, MockHttpServletResponse response) {
    }
}
