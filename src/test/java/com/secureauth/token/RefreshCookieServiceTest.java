package com.secureauth.token;

import static org.assertj.core.api.Assertions.assertThat;

import com.secureauth.config.properties.AuthProperties;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseCookie;
import org.springframework.mock.web.MockHttpServletRequest;

class RefreshCookieServiceTest {

    private final RefreshCookieService cookies = new RefreshCookieService(new AuthProperties(
            Duration.ofDays(30),
            Duration.ofDays(90),
            Duration.ofSeconds(10),
            12,
            12,
            64,
            5,
            Duration.ofMinutes(15),
            "__Secure-sa_rt",
            true,
            "Strict",
            "/api/v1/auth"));

    @Test
    void issuesHardenedRefreshCookie() {
        ResponseCookie cookie = cookies.issue("raw-refresh-token");

        assertThat(cookie.getName()).isEqualTo("__Secure-sa_rt");
        assertThat(cookie.getValue()).isEqualTo("raw-refresh-token");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Strict");
        assertThat(cookie.getPath()).isEqualTo("/api/v1/auth");
        assertThat(cookie.getMaxAge()).isEqualTo(Duration.ofDays(30));
    }

    @Test
    void extractsOnlyTheConfiguredCookie() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(
                new Cookie("other", "value"),
                new Cookie("__Secure-sa_rt", "raw-refresh-token"));

        assertThat(cookies.extract(request)).contains("raw-refresh-token");
    }

    @Test
    void treatsBlankCookieValuesAsAbsent() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setCookies(new Cookie("__Secure-sa_rt", "   "));

        assertThat(cookies.extract(request)).isEmpty();
        assertThat(cookies.extract(new MockHttpServletRequest())).isEmpty();
    }

    @Test
    void clearsCookieWithSameScope() {
        ResponseCookie cookie = cookies.clear();

        assertThat(cookie.getValue()).isEmpty();
        assertThat(cookie.getMaxAge()).isZero();
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.isSecure()).isTrue();
        assertThat(cookie.getSameSite()).isEqualTo("Strict");
        assertThat(cookie.getPath()).isEqualTo("/api/v1/auth");
    }
}
