package com.secureauth.config.properties;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import java.net.URI;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "secureauth.cors")
public record CorsProperties(@NotEmpty List<@NotBlank String> allowedOrigins) {

    public CorsProperties {
        if (allowedOrigins == null || allowedOrigins.isEmpty()) {
            throw new IllegalArgumentException("secureauth.cors.allowed-origins must not be empty");
        }
        for (String origin : allowedOrigins) {
            validateOrigin(origin);
        }
        allowedOrigins = List.copyOf(allowedOrigins);
    }

    private static void validateOrigin(String origin) {
        if (origin == null || origin.isBlank()) {
            throw new IllegalArgumentException("secureauth.cors.allowed-origins must not contain blank values");
        }

        URI uri;
        try {
            uri = URI.create(origin);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid CORS origin: " + origin, ex);
        }

        if (!"http".equals(uri.getScheme()) && !"https".equals(uri.getScheme())) {
            throw new IllegalArgumentException("CORS origin must use http or https: " + origin);
        }
        if (uri.getHost() == null) {
            throw new IllegalArgumentException("CORS origin must include a host: " + origin);
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("CORS origin must not contain a query or fragment: " + origin);
        }
        if (uri.getPath() != null && !uri.getPath().isEmpty() && !"/".equals(uri.getPath())) {
            throw new IllegalArgumentException("CORS origin must not contain a path: " + origin);
        }
    }
}
