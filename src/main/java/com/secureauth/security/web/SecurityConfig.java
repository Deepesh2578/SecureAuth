package com.secureauth.security.web;

import com.secureauth.config.properties.AuthProperties;
import com.secureauth.config.properties.CorsProperties;
import com.secureauth.config.properties.MfaProperties;
import com.secureauth.config.properties.SecurityProperties;
import com.secureauth.mfa.MfaChallengeCookieService;
import com.secureauth.mfa.MfaChallengeService;
import com.secureauth.security.jwt.JwtService;
import com.secureauth.security.revocation.RevocationStore;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.expression.WebExpressionAuthorizationManager;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            JwtService jwtService,
            RevocationStore revocationStore,
            AuthProperties authProperties,
            MfaProperties mfaProperties,
            MfaChallengeService mfaChallengeService,
            MfaChallengeCookieService mfaChallengeCookieService,
            CorsProperties corsProperties,
            SecurityProperties securityProperties,
            CookieCsrfTokenRepository csrfTokenRepository,
            RestAuthenticationEntryPoint authenticationEntryPoint,
            RestAccessDeniedHandler accessDeniedHandler,
            Clock clock) throws Exception {

        http
                .cors(cors -> cors.configurationSource(corsConfigurationSource(corsProperties)))
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfTokenRepository)
                        .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
                        // Stateless requests must not rotate the double-submit CSRF token on
                        // authentication. SessionManagementFilter treats every stateless request
                        // as a new authentication and would otherwise expire XSRF-TOKEN after
                        // the MFA password step-up, breaking the immediately following request.
                        .sessionAuthenticationStrategy(new NullAuthenticatedSessionStrategy())
                        .requireCsrfProtectionMatcher(new CookieCsrfRequestMatcher(
                                authProperties.refreshCookieName(), mfaProperties.cookieName())))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/api/v1/auth/csrf").permitAll()
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/register",
                                "/api/v1/auth/login",
                                "/api/v1/auth/refresh",
                                "/api/v1/auth/logout")
                        .permitAll()
                        .requestMatchers(
                                "/actuator/health",
                                "/actuator/health/**",
                                "/actuator/info",
                                "/error")
                        .permitAll()
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/mfa/verify",
                                "/api/v1/auth/mfa/recovery")
                        .access(new WebExpressionAuthorizationManager(
                                "hasAuthority('" + SecurityAuthorities.MFA_CHALLENGE + "')"))
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/mfa/enroll/reauth")
                        .access(new WebExpressionAuthorizationManager(
                                "hasAuthority('"
                                        + SecurityAuthorities.ACCESS_TOKEN_AUTHENTICATED + "')"))
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/mfa/enroll",
                                "/api/v1/auth/mfa/enroll/confirm")
                        .access(new WebExpressionAuthorizationManager(
                                "hasAuthority('" + SecurityAuthorities.MFA_ENROLLMENT + "')"))
                        .requestMatchers(HttpMethod.GET, "/api/v1/auth/mfa")
                        .access(new WebExpressionAuthorizationManager(
                                "hasAuthority('"
                                        + SecurityAuthorities.ACCESS_TOKEN_AUTHENTICATED + "')"))
                        .requestMatchers(
                                HttpMethod.POST,
                                "/api/v1/auth/mfa/disable",
                                "/api/v1/auth/mfa/recovery-codes/regenerate")
                        .access(new WebExpressionAuthorizationManager(
                                "hasAuthority('" + SecurityAuthorities.MFA_AUTHENTICATED + "')"))
                        .requestMatchers("/api/v1/admin/**")
                        .access(new WebExpressionAuthorizationManager(
                                "hasRole('ADMIN') and hasAuthority('"
                                        + SecurityAuthorities.MFA_AUTHENTICATED + "')"))
                        .anyRequest()
                        .access(new WebExpressionAuthorizationManager(
                                "hasAuthority('"
                                        + SecurityAuthorities.ACCESS_TOKEN_AUTHENTICATED + "')")))
                .headers(headers -> {
                    headers
                            .frameOptions(frame -> frame.deny())
                            .contentTypeOptions(Customizer.withDefaults())
                            .contentSecurityPolicy(csp -> csp.policyDirectives(
                                    "default-src 'none'; frame-ancestors 'none'; "
                                            + "base-uri 'none'; form-action 'none'"))
                            .referrerPolicy(referrer -> referrer.policy(
                                    ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                            .permissionsPolicy(permissions -> permissions.policy(
                                    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                                            + "magnetometer=(), microphone=(), payment=(), usb=()"));

                    if (securityProperties.hstsEnabled()) {
                        // TLS is normally terminated by a proxy, so the servlet request may
                        // look like HTTP. The prod profile enables this only when the public
                        // deployment is HTTPS; browsers ignore HSTS received over plain HTTP.
                        headers.httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(Duration.ofDays(365).toSeconds())
                                .requestMatcher(AnyRequestMatcher.INSTANCE));
                    }
                });

        http.addFilterBefore(
                new OriginValidationFilter(
                        corsProperties, authProperties.refreshCookieName(), mfaProperties.cookieName()),
                CsrfFilter.class);
        http.addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class);
        http.addFilterBefore(
                new BearerTokenAuthenticationFilter(jwtService, revocationStore),
                AnonymousAuthenticationFilter.class);
        http.addFilterBefore(
                new MfaChallengeAuthenticationFilter(
                        mfaChallengeService, mfaChallengeCookieService, clock),
                AnonymousAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    public CookieCsrfTokenRepository csrfTokenRepository(AuthProperties authProperties) {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieCustomizer(cookie -> cookie
                .path("/")
                .sameSite(authProperties.refreshCookieSameSite())
                .secure(authProperties.refreshCookieSecure()));
        return repository;
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource(CorsProperties corsProperties) {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(corsProperties.allowedOrigins());
        configuration.setAllowedMethods(
                List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(
                List.of("Authorization", "Content-Type", "Accept", "X-XSRF-TOKEN"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
