package com.secureauth.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

class ConfigurationYamlTest {

    private final YamlPropertySourceLoader loader = new YamlPropertySourceLoader();

    @ParameterizedTest
    @ValueSource(strings = {
            "application.yml",
            "application-dev.yml",
            "application-prod.yml",
            "application-test.yml"
    })
    void yamlFilesParseSuccessfully(String fileName) throws IOException {
        List<PropertySource<?>> sources = loader.load(fileName, new ClassPathResource(fileName));
        assertThat(sources).isNotEmpty();
    }

    @Test
    void baseConfigurationContainsRequiredKeys() throws IOException {
        PropertySource<?> source = loader.load("application.yml", new ClassPathResource("application.yml"))
                .getFirst();

        assertThat(source.getProperty("secureauth.jwt.issuer")).isNotNull();
        assertThat(source.getProperty("secureauth.jwt.private-key-path")).isNotNull();
        assertThat(String.valueOf(source.getProperty("secureauth.auth.refresh-cookie-path")))
                .contains("/api/v1/auth");
        assertThat(source.getProperty("secureauth.auth.failed-login-max-attempts")).isNotNull();
        assertThat(source.getProperty("secureauth.auth.failed-login-lock-duration")).isNotNull();
        assertThat(source.getProperty("secureauth.mfa.challenge-ttl")).isNotNull();
        assertThat(source.getProperty("secureauth.mfa.cookie-name")).isNotNull();
        assertThat(source.getProperty("secureauth.rate-limit.login-per-ip.limit")).isNotNull();
        assertThat(source.getProperty("secureauth.cors.allowed-origins")).isNotNull();
        assertThat(source.getProperty("secureauth.security.revocation-fail-open")).isNotNull();
        assertThat(source.getProperty("secureauth.security.hsts-enabled")).isNotNull();
        assertThat(String.valueOf(
                        source.getProperty("secureauth.security.forwarded-header-policy")))
                .contains("REJECT_AMBIGUOUS");
        assertThat(source.getProperty("spring.jpa.hibernate.ddl-auto")).isEqualTo("validate");
        assertThat(source.getProperty("server.forward-headers-strategy")).isEqualTo("none");
        assertThat(source.getProperty("management.endpoint.health.group.readiness.include"))
                .isEqualTo("readinessState,db,redis");
        // Hikari binds these two settings directly to long milliseconds, not Duration strings.
        assertThat(source.getProperty("spring.datasource.hikari.connection-timeout"))
                .isInstanceOf(Number.class);
        assertThat(source.getProperty("spring.datasource.hikari.validation-timeout"))
                .isInstanceOf(Number.class);
    }

    @Test
    void devProfileUsesNonSecureCookieNameForInsecureLocalHttp() throws IOException {
        PropertySource<?> source = loader
                .load("application-dev.yml", new ClassPathResource("application-dev.yml"))
                .getFirst();

        assertThat(source.getProperty("secureauth.auth.refresh-cookie-name")).isEqualTo("sa_rt");
        assertThat(source.getProperty("secureauth.auth.refresh-cookie-secure")).isEqualTo(false);
        // The dev profile inherits the base default (false) and must not enable HSTS.
        assertThat(source.getProperty("secureauth.security.hsts-enabled")).isNull();
    }

    @Test
    void productionProfileRequiresExplicitJwtAndCorsConfiguration() throws IOException {
        PropertySource<?> source = loader
                .load("application-prod.yml", new ClassPathResource("application-prod.yml"))
                .getFirst();

        assertThat(source.getProperty("secureauth.jwt.issuer"))
                .isEqualTo("${SECUREAUTH_JWT_ISSUER}");
        assertThat(source.getProperty("secureauth.jwt.audience"))
                .isEqualTo("${SECUREAUTH_JWT_AUDIENCE}");
        assertThat(source.getProperty("secureauth.jwt.key-id"))
                .isEqualTo("${SECUREAUTH_JWT_KEY_ID}");
        assertThat(source.getProperty("secureauth.jwt.private-key-path"))
                .isEqualTo("${SECUREAUTH_JWT_PRIVATE_KEY_PATH}");
        assertThat(source.getProperty("secureauth.cors.allowed-origins"))
                .isEqualTo("${SECUREAUTH_CORS_ALLOWED_ORIGINS}");
        assertThat(source.getProperty("secureauth.security.revocation-fail-open")).isEqualTo(false);
        assertThat(source.getProperty("secureauth.security.hsts-enabled")).isEqualTo(true);
    }
}
