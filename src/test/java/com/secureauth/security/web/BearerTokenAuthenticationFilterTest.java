package com.secureauth.security.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.secureauth.config.properties.JwtProperties;
import com.secureauth.security.jwt.JwtKeyProvider;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.security.revocation.RevocationStore;
import com.secureauth.security.revocation.RevocationStoreUnavailableException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

class BearerTokenAuthenticationFilterTest {

    private static final UUID USER_ID = UUID.fromString("44444444-4444-4444-4444-444444444444");
    private static final UUID SESSION_ID = UUID.fromString("55555555-5555-5555-5555-555555555555");

    private JwtService jwtService;
    private RevocationStore revocationStore;
    private BearerTokenAuthenticationFilter filter;

    @BeforeEach
    void setUp() throws Exception {
        SecurityContextHolder.clearContext();
        Path keyPath = Path.of(getClass().getResource("/keys/jwt-test-private.pem").toURI());
        JwtProperties properties = new JwtProperties(
                "https://issuer.test",
                "test-api",
                "test-kid",
                keyPath,
                Duration.ofMinutes(10),
                Duration.ofSeconds(30));
        jwtService = new JwtService(
                properties,
                new JwtKeyProvider(properties),
                Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC));
        revocationStore = mock(RevocationStore.class);
        filter = new BearerTokenAuthenticationFilter(jwtService, revocationStore);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void authenticatesValidToken() throws Exception {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);
        when(revocationStore.isRevoked(anyString(), any())).thenReturn(false);
        MockHttpServletRequest request = requestWithToken(token);

        MockFilterChain chain = run(request);

        assertThat(chain.getRequest()).isSameAs(request);
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertThat(authentication).isNotNull();
        assertThat(authentication.getPrincipal()).isInstanceOf(AuthenticatedUser.class);
        AuthenticatedUser principal = (AuthenticatedUser) authentication.getPrincipal();
        assertThat(principal.userId()).isEqualTo(USER_ID);
        assertThat(principal.sessionId()).isEqualTo(SESSION_ID);
        assertThat(principal.mfaAuthenticated()).isTrue();
        assertThat(authorityNames(authentication)).contains("ROLE_USER", SecurityAuthorities.MFA_AUTHENTICATED);
    }

    @Test
    void doesNotAddMfaAuthorityWithoutMfaClaim() throws Exception {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), false);
        when(revocationStore.isRevoked(anyString(), any())).thenReturn(false);

        run(requestWithToken(token));

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertThat(authorityNames(authentication)).contains("ROLE_USER");
        assertThat(authorityNames(authentication)).doesNotContain(SecurityAuthorities.MFA_AUTHENTICATED);
    }

    @Test
    void rejectsRevokedToken() throws Exception {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);
        when(revocationStore.isRevoked(anyString(), any())).thenReturn(true);

        MockFilterChain chain = run(requestWithToken(token));

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void rejectsInvalidToken() throws Exception {
        MockFilterChain chain = run(requestWithToken("not-a-jwt"));

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(revocationStore, never()).isRevoked(anyString(), any());
    }

    @Test
    void failsClosedWhenRevocationStoreIsUnavailable() throws Exception {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);
        when(revocationStore.isRevoked(anyString(), any()))
                .thenThrow(new RevocationStoreUnavailableException("down", new RuntimeException()));

        MockHttpServletRequest request = requestWithToken(token);
        run(request);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(request.getAttribute(RestAuthenticationEntryPoint.REVOCATION_UNAVAILABLE_ATTRIBUTE))
                .isEqualTo(Boolean.TRUE);
    }

    @Test
    void ignoresRequestsWithoutBearerHeader() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/me");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(revocationStore, never()).isRevoked(anyString(), any());
    }

    @Test
    void acceptsCaseInsensitiveBearerScheme() throws Exception {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);
        when(revocationStore.isRevoked(anyString(), any())).thenReturn(false);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/me");
        request.addHeader("Authorization", "bearer " + token);

        run(request);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    }

    private static MockHttpServletRequest requestWithToken(String token) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/me");
        request.addHeader("Authorization", "Bearer " + token);
        return request;
    }

    private MockFilterChain run(MockHttpServletRequest request) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        return chain;
    }

    private static Set<String> authorityNames(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());
    }
}
