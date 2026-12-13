package com.secureauth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.ForwardedHeaderPolicy;
import com.secureauth.config.properties.JwtProperties;
import com.secureauth.config.properties.SecurityProperties;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.mock.env.MockEnvironment;

class ProductionConfigurationValidatorTest {

    private static final JwtProperties VALID_PRODUCTION_JWT = jwt(
            Path.of("D:/secrets/jwt-private.pem"),
            "https://auth.example.com",
            "prod-2026-01");

    private static final ApplicationContextRunner CONTEXT_RUNNER = new ApplicationContextRunner()
            .withUserConfiguration(ValidatorConfig.class)
            .withPropertyValues(
                    "secureauth.jwt.issuer=https://auth.example.com",
                    "secureauth.jwt.audience=secureauth-api",
                    "secureauth.jwt.key-id=prod-2026-01",
                    "secureauth.jwt.private-key-path=D:/secrets/jwt-private.pem",
                    "secureauth.jwt.access-token-ttl=10m",
                    "secureauth.jwt.clock-skew=30s",
                    "secureauth.security.revocation-fail-open=false",
                    "secureauth.security.hsts-enabled=true");

    @Test
    void springContextFailsWhenNoProfileIsActive() {
        CONTEXT_RUNNER.run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("explicit Spring profile");
        });
    }

    @Test
    void springContextRejectsProdCombinedWithDev() {
        CONTEXT_RUNNER.withPropertyValues("spring.profiles.active=prod,dev").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure())
                    .hasStackTraceContaining("must not be active together");
        });
    }

    @Test
    void springContextStartsWithPermittedDevAndTestProfiles() {
        CONTEXT_RUNNER.withPropertyValues("spring.profiles.active=dev,test").run(context -> {
            assertThat(context).hasNotFailed();
        });
    }

    @Test
    void springContextStartsWithProductionProfile() {
        CONTEXT_RUNNER.withPropertyValues("spring.profiles.active=prod").run(context -> {
            assertThat(context).hasNotFailed();
        });
    }

    @Test
    void rejectsFailOpenRevocationInProduction() {
        assertThatThrownBy(() -> validate(true, true, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("revocation-fail-open");
    }

    @Test
    void rejectsProductionWithoutHsts() {
        assertThatThrownBy(() -> validate(false, false, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("hsts-enabled");
    }

    @Test
    void rejectsDevAndProdProfilesTogether() {
        assertThatThrownBy(() -> validate(false, true, "prod", "dev"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must not be active together");
    }

    @Test
    void rejectsTestAndProdProfilesTogether() {
        assertThatThrownBy(() -> validate(false, true, "prod", "test"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must not be active together");
    }

    @Test
    void rejectsMissingActiveProfile() {
        assertThatThrownBy(() -> validate(false, true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit Spring profile");
    }

    @Test
    void rejectsUnknownProfileWithoutPermittedProfile() {
        assertThatThrownBy(() -> validate(false, true, "staging"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("explicit Spring profile");
    }

    @Test
    void acceptsSafeProductionConfiguration() {
        assertThatCode(() -> validate(false, true, "prod"))
                .doesNotThrowAnyException();
    }

    @Test
    void leavesDevelopmentAndTestProfilesAlone() {
        assertThatCode(() -> validate(true, false, "dev", "test"))
                .doesNotThrowAnyException();
    }

    @Test
    void acceptsExplicitDevelopmentProfile() {
        assertThatCode(() -> validate(true, false, "dev"))
                .doesNotThrowAnyException();
    }

    @Test
    void acceptsExplicitTestProfile() {
        assertThatCode(() -> validate(true, false, "test"))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsProductionWithDevelopmentKeyPath() {
        JwtProperties jwt = jwt(
                Path.of("./secrets/dev/jwt-private.pem"),
                "https://auth.example.com",
                "prod-2026-01");

        assertThatThrownBy(() -> validate(false, true, jwt, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("private-key-path")
                .hasMessageContaining("development or test key material");
    }

    @Test
    void rejectsProductionWithTestKeyPath() {
        JwtProperties jwt = jwt(
                Path.of("target/test-classes/keys/jwt-test-private.pem"),
                "https://auth.example.com",
                "prod-2026-01");

        assertThatThrownBy(() -> validate(false, true, jwt, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("private-key-path")
                .hasMessageContaining("development or test key material");
    }

    @Test
    void rejectsProductionWithDevelopmentIssuer() {
        JwtProperties jwt = jwt(
                VALID_PRODUCTION_JWT.privateKeyPath(),
                "https://secureauth.local",
                "prod-2026-01");

        assertThatThrownBy(() -> validate(false, true, jwt, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("issuer")
                .hasMessageContaining("development default");
    }

    @Test
    void rejectsProductionWithDevelopmentKeyId() {
        JwtProperties jwt = jwt(
                VALID_PRODUCTION_JWT.privateKeyPath(),
                "https://auth.example.com",
                "dev-2026-01");

        assertThatThrownBy(() -> validate(false, true, jwt, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("key-id")
                .hasMessageContaining("development default");
    }

    @Test
    void rejectsProductionWithBlankPrivateKeyPath() {
        JwtProperties jwt = jwt(
                Path.of(" "),
                "https://auth.example.com",
                "prod-2026-01");

        assertThatThrownBy(() -> validate(false, true, jwt, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("private-key-path must be set");
    }

    private static void validate(
            boolean revocationFailOpen, boolean hstsEnabled, String... profiles) {
        validate(revocationFailOpen, hstsEnabled, VALID_PRODUCTION_JWT, profiles);
    }

    private static void validate(
            boolean revocationFailOpen,
            boolean hstsEnabled,
            JwtProperties jwtProperties,
            String... profiles) {
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles(profiles);
        new ProductionConfigurationValidator(
                environment,
                new SecurityProperties(
                        revocationFailOpen,
                        List.of(),
                        hstsEnabled,
                        ForwardedHeaderPolicy.REJECT_AMBIGUOUS),
                jwtProperties);
    }

    private static JwtProperties jwt(Path privateKeyPath, String issuer, String keyId) {
        return new JwtProperties(
                issuer,
                "secureauth-api",
                keyId,
                privateKeyPath,
                Duration.ofMinutes(10),
                Duration.ofSeconds(30));
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties({JwtProperties.class, SecurityProperties.class})
    @Import(ProductionConfigurationValidator.class)
    static class ValidatorConfig {
    }
}
