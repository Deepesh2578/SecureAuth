package com.secureauth.config;

import com.secureauth.config.properties.JwtProperties;
import com.secureauth.config.properties.SecurityProperties;
import java.nio.file.Path;
import java.util.Locale;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Rejects configurations that would silently weaken security defaults.
 *
 * <p>An explicit {@code dev}, {@code test}, or {@code prod} profile is required. The
 * development and test profiles may deliberately use non-secure cookies, development
 * signing keys, and fail-open revocation for local work. Those choices must never be
 * inherited by a production deployment, and mixing {@code prod} with {@code dev} or
 * {@code test} would make the effective configuration ambiguous.</p>
 */
@Component
public class ProductionConfigurationValidator {

    private static final String DEVELOPMENT_ISSUER = "https://secureauth.local";
    private static final String DEVELOPMENT_KEY_ID = "dev-2026-01";

    public ProductionConfigurationValidator(
            Environment environment,
            SecurityProperties securityProperties,
            JwtProperties jwtProperties) {
        boolean dev = environment.acceptsProfiles(Profiles.of("dev"));
        boolean test = environment.acceptsProfiles(Profiles.of("test"));
        boolean prod = environment.acceptsProfiles(Profiles.of("prod"));

        if (!dev && !test && !prod) {
            throw new IllegalStateException(
                    "An explicit Spring profile is required: activate 'dev', 'test', or 'prod'");
        }
        if (prod && (dev || test)) {
            throw new IllegalStateException(
                    "The dev/test and prod profiles must not be active together");
        }
        if (!prod) {
            return;
        }
        if (securityProperties.revocationFailOpen()) {
            throw new IllegalStateException(
                    "secureauth.security.revocation-fail-open must be false in the prod profile");
        }
        if (!securityProperties.hstsEnabled()) {
            throw new IllegalStateException(
                    "secureauth.security.hsts-enabled must be true in the prod profile");
        }
        validateProductionJwt(jwtProperties);
    }

    private static void validateProductionJwt(JwtProperties jwtProperties) {
        if (jwtProperties == null) {
            throw new IllegalStateException("secureauth.jwt configuration is missing");
        }

        Path privateKeyPath = jwtProperties.privateKeyPath();
        if (privateKeyPath == null || privateKeyPath.toString().isBlank()) {
            throw new IllegalStateException(
                    "secureauth.jwt.private-key-path must be set in the prod profile");
        }
        if (pointsAtDevelopmentKeyMaterial(privateKeyPath)) {
            throw new IllegalStateException(
                    "secureauth.jwt.private-key-path must not point at development or test key "
                            + "material in the prod profile");
        }
        if (DEVELOPMENT_ISSUER.equals(jwtProperties.issuer())) {
            throw new IllegalStateException(
                    "secureauth.jwt.issuer must not use the development default in the prod profile");
        }
        if (DEVELOPMENT_KEY_ID.equals(jwtProperties.keyId())) {
            throw new IllegalStateException(
                    "secureauth.jwt.key-id must not use the development default in the prod profile");
        }
    }

    private static boolean pointsAtDevelopmentKeyMaterial(Path privateKeyPath) {
        String normalized = privateKeyPath.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        if (!normalized.startsWith("/")) {
            normalized = "/" + normalized;
        }
        if (!normalized.endsWith("/")) {
            normalized = normalized + "/";
        }

        return normalized.contains("/secrets/dev/")
                || normalized.contains("/secrets/test/")
                || normalized.contains("/target/test-classes/")
                || normalized.contains("/src/test/")
                || normalized.endsWith("/jwt-test-private.pem/");
    }
}
