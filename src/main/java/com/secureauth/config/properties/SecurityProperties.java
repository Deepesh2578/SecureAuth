package com.secureauth.config.properties;

import jakarta.validation.constraints.NotBlank;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "secureauth.security")
public record SecurityProperties(
        boolean revocationFailOpen,
        List<@NotBlank String> trustedProxies,
        boolean hstsEnabled,
        ForwardedHeaderPolicy forwardedHeaderPolicy
) {

    public SecurityProperties {
        trustedProxies = trustedProxies == null ? List.of() : List.copyOf(trustedProxies);
        forwardedHeaderPolicy = forwardedHeaderPolicy == null
                ? ForwardedHeaderPolicy.REJECT_AMBIGUOUS
                : forwardedHeaderPolicy;
    }
}
