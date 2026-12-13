package com.secureauth.config.properties;

import jakarta.validation.constraints.Min;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Bounds applied before request bodies reach controllers or Jackson.
 *
 * <p>{@code maxBodyBytes} is inclusive: a body of exactly this size is accepted, and a
 * body one byte larger is rejected with HTTP 413. The parser limits apply to the shared
 * Spring MVC ObjectMapper.</p>
 */
@Validated
@ConfigurationProperties(prefix = "secureauth.request")
public record RequestLimitsProperties(
        @Min(value = 1024, message = "max-body-bytes must be at least 1024")
        int maxBodyBytes,

        @Min(value = 8, message = "max-nesting-depth must be at least 8")
        int maxNestingDepth,

        @Min(value = 256, message = "max-string-length must be at least 256")
        int maxStringLength,

        @Min(value = 8, message = "max-number-length must be at least 8")
        int maxNumberLength
) {
}
