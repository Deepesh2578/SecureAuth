package com.secureauth.config;

import com.fasterxml.jackson.core.StreamReadConstraints;
import com.secureauth.config.properties.RequestLimitsProperties;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Applies bounded streaming limits to the Spring MVC Jackson mapper. Default typing is
 * not changed; the polymorphic type validator remains enabled.
 */
@Configuration(proxyBeanMethods = false)
public class JacksonConfig {

    @Bean
    Jackson2ObjectMapperBuilderCustomizer jacksonStreamReadConstraints(
            RequestLimitsProperties properties) {
        return builder -> builder.postConfigurer(objectMapper -> objectMapper
                .getFactory()
                .setStreamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(properties.maxNestingDepth())
                        .maxStringLength(properties.maxStringLength())
                        .maxNumberLength(properties.maxNumberLength())
                        .build()));
    }
}
