package com.secureauth.security.jwt;

import com.secureauth.config.properties.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Issues and verifies short-lived RS256 access tokens.
 *
 * <p>Tokens carry the user id ({@code sub}), session/family id ({@code sid}), token id
 * ({@code jti}), roles, and whether MFA was completed for the session. Administrator
 * authority is only ever minted for MFA-authenticated sessions.</p>
 */
@Service
public class JwtService {

    public static final String CLAIM_TOKEN_USE = "token_use";
    public static final String TOKEN_USE_ACCESS = "access";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_MFA = "mfa";
    public static final String CLAIM_SESSION_ID = "sid";
    public static final String ROLE_ADMIN = "ROLE_ADMIN";

    private static final Pattern ROLE_PATTERN = Pattern.compile("ROLE_[A-Z0-9_]{1,45}");

    private final JwtProperties properties;
    private final JwtKeyProvider keyProvider;
    private final Clock clock;
    private final io.jsonwebtoken.JwtParser parser;

    @Autowired
    public JwtService(JwtProperties properties, JwtKeyProvider keyProvider, Clock clock) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.parser = Jwts.parser()
                // Only RS256 is accepted. Without this restriction JJWT would also accept
                // other RSA-family algorithms (for example RS512) signed by the same key.
                .sig().clear().add(Jwts.SIG.RS256).and()
                .verifyWith(keyProvider.publicKey())
                .requireIssuer(properties.issuer())
                .requireAudience(properties.audience())
                .clockSkewSeconds(properties.clockSkew().toSeconds())
                .clock(() -> Date.from(this.clock.instant()))
                .build();
    }

    /**
     * Issues an access token for an authenticated session.
     *
     * @param userId authenticated user id
     * @param sessionId refresh-token family id; used for session-wide revocation
     * @param roles granted roles; {@code ROLE_ADMIN} is dropped when MFA was not completed
     * @param mfaAuthenticated whether the session completed a second factor
     */
    public String issueAccessToken(
            UUID userId, UUID sessionId, Collection<String> roles, boolean mfaAuthenticated) {
        Objects.requireNonNull(userId, "userId");
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(roles, "roles");

        List<String> effectiveRoles = normalizeRoles(roles, mfaAuthenticated);
        Instant issuedAt = clock.instant();
        Instant expiresAt = issuedAt.plus(properties.accessTokenTtl());

        return Jwts.builder()
                .header()
                .keyId(keyProvider.keyId())
                .and()
                .issuer(properties.issuer())
                .subject(userId.toString())
                .audience()
                .add(properties.audience())
                .and()
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(expiresAt))
                .id(UUID.randomUUID().toString())
                .claim(CLAIM_TOKEN_USE, TOKEN_USE_ACCESS)
                .claim(CLAIM_SESSION_ID, sessionId.toString())
                .claim(CLAIM_MFA, mfaAuthenticated)
                .claim(CLAIM_ROLES, effectiveRoles)
                .signWith(keyProvider.privateKey(), Jwts.SIG.RS256)
                .compact();
    }

    /**
     * Verifies and extracts access-token claims. Any signature, issuer, audience, key-id,
     * expiry, token-use, or claim-shape failure is reported as {@link InvalidTokenException}.
     */
    public AccessTokenClaims parseAccessToken(String token) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("Access token is missing");
        }

        try {
            Jws<Claims> jws = parser.parseSignedClaims(token);
            if (!Jwts.SIG.RS256.getId().equals(jws.getHeader().getAlgorithm())) {
                throw new InvalidTokenException("Access token was not signed with RS256");
            }
            if (!keyProvider.keyId().equals(jws.getHeader().getKeyId())) {
                throw new InvalidTokenException("Access token was signed by an unknown key");
            }
            return toClaims(jws.getPayload());
        } catch (InvalidTokenException ex) {
            throw ex;
        } catch (ExpiredJwtException ex) {
            throw new InvalidTokenException("Access token has expired", ex);
        } catch (JwtException | IllegalArgumentException ex) {
            throw new InvalidTokenException("Access token is invalid", ex);
        }
    }

    private AccessTokenClaims toClaims(Claims claims) {
        if (!TOKEN_USE_ACCESS.equals(claims.get(CLAIM_TOKEN_USE, String.class))) {
            throw new InvalidTokenException("Token is not an access token");
        }

        UUID userId = parseUuid(claims.getSubject(), "subject");
        UUID sessionId = parseUuid(claims.get(CLAIM_SESSION_ID, String.class), "session id");
        String tokenId = claims.getId();
        if (tokenId == null || tokenId.isBlank()) {
            throw new InvalidTokenException("Access token is missing a token id");
        }

        Boolean mfa = claims.get(CLAIM_MFA, Boolean.class);
        if (mfa == null) {
            throw new InvalidTokenException("Access token is missing the MFA claim");
        }

        Set<String> roles = readRoles(claims);
        if (roles.contains(ROLE_ADMIN) && !mfa) {
            throw new InvalidTokenException("Administrator authority requires MFA");
        }

        Date issuedAt = claims.getIssuedAt();
        Date expiresAt = claims.getExpiration();
        if (issuedAt == null || expiresAt == null) {
            throw new InvalidTokenException("Access token is missing issued-at or expiration");
        }
        if (!expiresAt.toInstant().isAfter(issuedAt.toInstant())) {
            throw new InvalidTokenException("Access token expiration is not after issued-at");
        }
        if (issuedAt.toInstant().isAfter(clock.instant().plus(properties.clockSkew()))) {
            throw new InvalidTokenException("Access token was issued in the future");
        }

        return new AccessTokenClaims(
                userId,
                sessionId,
                tokenId,
                roles,
                mfa,
                issuedAt.toInstant(),
                expiresAt.toInstant(),
                claims.getIssuer(),
                claims.getAudience());
    }

    private static Set<String> readRoles(Claims claims) {
        Object raw = claims.get(CLAIM_ROLES);
        if (!(raw instanceof Collection<?> values)) {
            throw new InvalidTokenException("Access token is missing roles");
        }

        Set<String> roles = new LinkedHashSet<>();
        for (Object value : values) {
            if (!(value instanceof String role) || !ROLE_PATTERN.matcher(role).matches()) {
                throw new InvalidTokenException("Access token contains an invalid role");
            }
            roles.add(role);
        }
        return Set.copyOf(roles);
    }

    private static UUID parseUuid(String value, String claimName) {
        if (value == null || value.isBlank()) {
            throw new InvalidTokenException("Access token is missing " + claimName);
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            throw new InvalidTokenException("Access token has an invalid " + claimName, ex);
        }
    }

    private static List<String> normalizeRoles(Collection<String> roles, boolean mfaAuthenticated) {
        List<String> normalized = new ArrayList<>();
        for (String role : roles) {
            if (role == null) {
                throw new IllegalArgumentException("Roles must not contain null");
            }
            String candidate = role.trim();
            if (!ROLE_PATTERN.matcher(candidate).matches()) {
                throw new IllegalArgumentException("Invalid role name: " + role);
            }
            if (ROLE_ADMIN.equals(candidate) && !mfaAuthenticated) {
                continue;
            }
            normalized.add(candidate);
        }
        normalized.sort(String::compareTo);
        return List.copyOf(new LinkedHashSet<>(normalized));
    }
}
