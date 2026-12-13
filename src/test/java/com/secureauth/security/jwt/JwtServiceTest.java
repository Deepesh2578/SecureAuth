package com.secureauth.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.config.properties.JwtProperties;
import io.jsonwebtoken.Jwts;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class JwtServiceTest {

    private static final String ISSUER = "https://issuer.test";
    private static final String AUDIENCE = "test-api";
    private static final String KEY_ID = "test-kid";
    private static final UUID USER_ID = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID SESSION_ID = UUID.fromString("22222222-2222-2222-2222-222222222222");
    private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");

    private MutableClock clock;
    private JwtProperties properties;
    private JwtKeyProvider keyProvider;
    private JwtService jwtService;

    @BeforeEach
    void setUp() throws Exception {
        clock = new MutableClock(NOW);
        Path keyPath = Path.of(getClass().getResource("/keys/jwt-test-private.pem").toURI());
        properties = new JwtProperties(
                ISSUER, AUDIENCE, KEY_ID, keyPath, Duration.ofMinutes(10), Duration.ofSeconds(30));
        keyProvider = new JwtKeyProvider(properties);
        jwtService = new JwtService(properties, keyProvider, clock);
    }

    @Test
    void issuesAndParsesAccessToken() {
        String token = jwtService.issueAccessToken(
                USER_ID, SESSION_ID, List.of("ROLE_USER", "ROLE_ADMIN"), true);

        AccessTokenClaims claims = jwtService.parseAccessToken(token);

        assertThat(claims.userId()).isEqualTo(USER_ID);
        assertThat(claims.sessionId()).isEqualTo(SESSION_ID);
        assertThat(claims.roles()).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        assertThat(claims.mfaAuthenticated()).isTrue();
        assertThat(claims.tokenId()).isNotBlank();
        assertThat(claims.issuer()).isEqualTo(ISSUER);
        assertThat(claims.audience()).containsExactly(AUDIENCE);
        assertThat(claims.issuedAt()).isEqualTo(NOW);
        assertThat(claims.expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(10)));
    }

    @Test
    void dropsAdministratorRoleWhenMfaIsMissing() {
        String token = jwtService.issueAccessToken(
                USER_ID, SESSION_ID, List.of("ROLE_USER", "ROLE_ADMIN"), false);

        AccessTokenClaims claims = jwtService.parseAccessToken(token);

        assertThat(claims.roles()).containsExactly("ROLE_USER");
        assertThat(claims.mfaAuthenticated()).isFalse();
    }

    @Test
    void normalizesAndSortsRoles() {
        String token = jwtService.issueAccessToken(
                USER_ID, SESSION_ID, List.of(" ROLE_USER ", "ROLE_SUPPORT"), true);

        AccessTokenClaims claims = jwtService.parseAccessToken(token);

        assertThat(claims.roles()).containsExactlyInAnyOrder("ROLE_SUPPORT", "ROLE_USER");
    }

    @Test
    void rejectsInvalidRoleNames() {
        assertThatThrownBy(() -> jwtService.issueAccessToken(
                USER_ID, SESSION_ID, List.of("ADMIN"), true))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsExpiredToken() {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);

        clock.advance(Duration.ofMinutes(10).plusSeconds(31));

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void acceptsTokenInsideClockSkew() {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);

        clock.advance(Duration.ofMinutes(10).plusSeconds(20));

        assertThat(jwtService.parseAccessToken(token).userId()).isEqualTo(USER_ID);
    }

    @Test
    void rejectsWrongIssuer() {
        String token = signToken(ISSUER + "/other", AUDIENCE, KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), true, List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsWrongAudience() {
        String token = signToken(ISSUER, "other-api", KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), true, List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsUnknownKeyId() {
        String token = signToken(ISSUER, AUDIENCE, "unknown-kid", now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), true, List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("unknown key");
    }

    @Test
    void rejectsSignatureFromAnotherKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair other = generator.generateKeyPair();

        String token = signToken(other.getPrivate(), KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), true, List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsNonRs256SignatureEvenWithTheSameKey() {
        String token = Jwts.builder()
                .header().keyId(KEY_ID).and()
                .issuer(ISSUER)
                .subject(USER_ID.toString())
                .audience().add(AUDIENCE).and()
                .issuedAt(now())
                .expiration(plusMinutes(10))
                .id(UUID.randomUUID().toString())
                .claim(JwtService.CLAIM_TOKEN_USE, JwtService.TOKEN_USE_ACCESS)
                .claim(JwtService.CLAIM_SESSION_ID, SESSION_ID.toString())
                .claim(JwtService.CLAIM_MFA, true)
                .claim(JwtService.CLAIM_ROLES, List.of("ROLE_USER"))
                .signWith(keyProvider.privateKey(), Jwts.SIG.RS512)
                .compact();

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsTamperedToken() {
        String token = jwtService.issueAccessToken(USER_ID, SESSION_ID, List.of("ROLE_USER"), true);
        String tampered = token.substring(0, token.length() - 3) + "abc";

        assertThatThrownBy(() -> jwtService.parseAccessToken(tampered))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsMissingTokenUse() {
        String token = signToken(ISSUER, AUDIENCE, KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), true, List.of("ROLE_USER"), null);

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsMissingMfaClaim() {
        String token = signToken(ISSUER, AUDIENCE, KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), null, List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsInvalidRole() {
        String token = signToken(ISSUER, AUDIENCE, KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), true, List.of("ADMIN"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsAdministratorClaimWithoutMfa() {
        String token = signToken(ISSUER, AUDIENCE, KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), SESSION_ID.toString(), false, List.of("ROLE_ADMIN"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("requires MFA");
    }

    @Test
    void rejectsFutureIssuedAt() {
        String token = signToken(ISSUER, AUDIENCE, KEY_ID,
                Date.from(clock.instant().plus(Duration.ofMinutes(5))),
                plusMinutes(10), USER_ID.toString(), SESSION_ID.toString(), true,
                List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(token))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("future");
    }

    @Test
    void rejectsMissingSubjectOrSession() {
        String missingSubject = signToken(ISSUER, AUDIENCE, KEY_ID, now(), plusMinutes(10),
                null, SESSION_ID.toString(), true, List.of("ROLE_USER"), "access");
        String missingSession = signToken(ISSUER, AUDIENCE, KEY_ID, now(), plusMinutes(10),
                USER_ID.toString(), null, true, List.of("ROLE_USER"), "access");

        assertThatThrownBy(() -> jwtService.parseAccessToken(missingSubject))
                .isInstanceOf(InvalidTokenException.class);
        assertThatThrownBy(() -> jwtService.parseAccessToken(missingSession))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsBlankToken() {
        assertThatThrownBy(() -> jwtService.parseAccessToken(" "))
                .isInstanceOf(InvalidTokenException.class);
    }

    private Date now() {
        return Date.from(clock.instant());
    }

    private Date plusMinutes(long minutes) {
        return Date.from(clock.instant().plus(Duration.ofMinutes(minutes)));
    }

    private String signToken(
            String issuer,
            String audience,
            String keyId,
            Date issuedAt,
            Date expiresAt,
            String subject,
            String sessionId,
            Boolean mfa,
            List<String> roles,
            String tokenUse) {
        return signToken(keyProvider.privateKey(), keyId, issuer, audience, issuedAt, expiresAt,
                subject, sessionId, mfa, roles, tokenUse);
    }

    private static String signToken(
            PrivateKey key,
            String keyId,
            Date issuedAt,
            Date expiresAt,
            String subject,
            String sessionId,
            Boolean mfa,
            List<String> roles,
            String tokenUse) {
        return signToken(key, keyId, ISSUER, AUDIENCE, issuedAt, expiresAt, subject, sessionId,
                mfa, roles, tokenUse);
    }

    private static String signToken(
            PrivateKey key,
            String keyId,
            String issuer,
            String audience,
            Date issuedAt,
            Date expiresAt,
            String subject,
            String sessionId,
            Boolean mfa,
            List<String> roles,
            String tokenUse) {
        var builder = Jwts.builder();
        if (keyId != null) {
            builder.header().keyId(keyId).and();
        }
        builder.issuer(issuer);
        if (subject != null) {
            builder.subject(subject);
        }
        if (audience != null) {
            builder.audience().add(audience).and();
        }
        builder.issuedAt(issuedAt).expiration(expiresAt).id(UUID.randomUUID().toString());
        if (sessionId != null) {
            builder.claim(JwtService.CLAIM_SESSION_ID, sessionId);
        }
        if (mfa != null) {
            builder.claim(JwtService.CLAIM_MFA, mfa);
        }
        if (roles != null) {
            builder.claim(JwtService.CLAIM_ROLES, roles);
        }
        if (tokenUse != null) {
            builder.claim(JwtService.CLAIM_TOKEN_USE, tokenUse);
        }
        return builder.signWith(key, Jwts.SIG.RS256).compact();
    }

    private static final class MutableClock extends Clock {

        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}
