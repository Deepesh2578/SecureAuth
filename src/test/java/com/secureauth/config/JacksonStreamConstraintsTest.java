package com.secureauth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.cfg.PackageVersion;
import com.secureauth.config.properties.RequestLimitsProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.autoconfigure.json.JsonTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.TestPropertySource;

@JsonTest
@Import(JacksonConfig.class)
@EnableConfigurationProperties(RequestLimitsProperties.class)
@TestPropertySource(properties = {
        "secureauth.request.max-body-bytes=65536",
        "secureauth.request.max-nesting-depth=64",
        "secureauth.request.max-string-length=16384",
        "secureauth.request.max-number-length=100"
})
class JacksonStreamConstraintsTest {

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void appliesConfiguredStreamReadConstraints() {
        StreamReadConstraints constraints = objectMapper.getFactory().streamReadConstraints();

        assertThat(constraints.getMaxNestingDepth()).isEqualTo(64);
        assertThat(constraints.getMaxStringLength()).isEqualTo(16384);
        assertThat(constraints.getMaxNumberLength()).isEqualTo(100);
    }

    @Test
    void resolvesPatchedJacksonDatabindVersion() {
        assertThat(PackageVersion.VERSION.toString()).isEqualTo("2.21.8");
    }

    @Test
    void rejectsExcessiveNestingDepth() {
        String nested = "[".repeat(65) + "0" + "]".repeat(65);

        assertThatThrownBy(() -> objectMapper.readTree(nested))
                .isInstanceOf(JsonProcessingException.class)
                .hasMessageContaining("nesting depth");
    }

    @Test
    void rejectsExcessiveStringLength() {
        String value = "\"" + "a".repeat(16_385) + "\"";

        assertThatThrownBy(() -> objectMapper.readTree(value))
                .isInstanceOf(JsonProcessingException.class)
                .hasMessageContaining("String value length");
    }

    @Test
    void rejectsExcessiveNumberLength() {
        String value = "1".repeat(101);

        assertThatThrownBy(() -> objectMapper.readTree(value))
                .isInstanceOf(JsonProcessingException.class)
                .hasMessageContaining("Number value length");
    }

    @Test
    void parsesLegitimateAuthenticationPayload() throws Exception {
        JsonNode parsed = objectMapper.readTree(
                "{\"email\":\"user@example.com\",\"password\":\"Correct-Horse-Battery-9\"}");

        assertThat(parsed.get("email").asText()).isEqualTo("user@example.com");
    }
}
