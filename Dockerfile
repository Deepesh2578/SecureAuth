# syntax=docker/dockerfile:1.7

# Build stage. Only main sources are copied; test sources and test keys never enter
# the build context or the build stage.
FROM maven:3.9.16-eclipse-temurin-21 AS build
WORKDIR /workspace

COPY pom.xml ./
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -ntp -Dmaven.test.skip=true dependency:go-offline

COPY src/main ./src/main
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -ntp -Dmaven.test.skip=true package

# Runtime stage. The image contains only the JRE, the executable jar, and a
# dedicated non-root account.
FROM eclipse-temurin:21.0.13.1_2-jre-alpine

RUN addgroup -S -g 10001 secureauth \
    && adduser -S -D -H -u 10001 -G secureauth secureauth

WORKDIR /app

COPY --from=build --chown=10001:10001 \
    /workspace/target/secureauth-*.jar /app/app.jar

ENV TZ=UTC

USER 10001:10001

EXPOSE 8080

ENTRYPOINT ["java", \
    "-XX:MaxRAMPercentage=75.0", \
    "-XX:+ExitOnOutOfMemoryError", \
    "-Djava.io.tmpdir=/tmp", \
    "-Duser.home=/tmp", \
    "-jar", "/app/app.jar"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/actuator/health/liveness >/dev/null || exit 1
