package com.secureauth.config;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import io.swagger.v3.oas.annotations.servers.Server;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI metadata for the authentication API. springdoc is disabled outside the dev
 * profile, so these definitions are only served when explicitly enabled.
 */
@Configuration(proxyBeanMethods = false)
@OpenAPIDefinition(
        info = @Info(
                title = "SecureAuth API",
                version = "v1",
                description = """
                        Authentication and authorization API with short-lived RS256 access
                        tokens, rotating refresh cookies, CSRF/Origin protection, and TOTP MFA.
                        Browser clients must fetch /api/v1/auth/csrf before state-changing
                        requests. Access tokens are sent as Authorization: Bearer <token>.
                        """),
        servers = @Server(url = "/", description = "Current host"))
@SecurityScheme(
        name = "bearerAuth",
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT")
public class OpenApiConfig {
}
