package com.secureauth.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.secureauth.audit.AuditEvent;
import com.secureauth.audit.AuditEventRepository;
import com.secureauth.audit.AuditOutcome;
import com.secureauth.mfa.MfaConfiguration;
import com.secureauth.mfa.MfaConfigurationRepository;
import com.secureauth.recovery.RecoveryCode;
import com.secureauth.recovery.RecoveryCodeRepository;
import com.secureauth.role.Role;
import com.secureauth.role.RoleRepository;
import com.secureauth.role.UserRole;
import com.secureauth.role.UserRoleRepository;
import com.secureauth.token.RefreshToken;
import com.secureauth.token.RefreshTokenFamily;
import com.secureauth.token.RefreshTokenFamilyRepository;
import com.secureauth.token.RefreshTokenRepository;
import com.secureauth.token.RevocationReason;
import com.secureauth.user.AccountStatus;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Exercises the real Flyway schema and JPA mappings against PostgreSQL 17.
 * Every test rolls back its transaction.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@ActiveProfiles("test")
@Testcontainers
@Transactional
class PersistenceLayerIT {

    private static final String BCRYPT_HASH =
            "$2a$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

    @Container
    @ServiceConnection
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:17-alpine");

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private UserRoleRepository userRoleRepository;

    @Autowired
    private RefreshTokenFamilyRepository refreshTokenFamilyRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private MfaConfigurationRepository mfaConfigurationRepository;

    @Autowired
    private RecoveryCodeRepository recoveryCodeRepository;

    @Autowired
    private AuditEventRepository auditEventRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private Environment environment;

    @Test
    void flywayMigrationsAndSchemaValidationAreActive() {
        assertThat(environment.getProperty("spring.jpa.hibernate.ddl-auto")).isEqualTo("validate");

        List<String> appliedVersions = jdbcTemplate.queryForList(
                "select version from flyway_schema_history where success = true and version is not null",
                String.class);

        assertThat(appliedVersions).contains("1", "2", "3", "4", "5", "6", "7");
    }

    @Test
    void schemaUsesExpectedPostgresTypes() {
        Map<String, String> types = new HashMap<>();
        for (Map<String, Object> row : jdbcTemplate.queryForList("""
                select table_name, column_name, data_type
                  from information_schema.columns
                 where table_schema = 'public'
                """)) {
            types.put(row.get("table_name") + "." + row.get("column_name"),
                    (String) row.get("data_type"));
        }

        assertThat(types)
                .containsEntry("audit_events.details", "jsonb")
                .containsEntry("mfa_configurations.secret_ciphertext", "bytea")
                .containsEntry("recovery_codes.code_hash", "bytea")
                .containsEntry("users.email_verified_at", "timestamp with time zone")
                .containsEntry("users.created_at", "timestamp with time zone")
                .containsEntry("refresh_token_families.client_ip", "character varying")
                .containsEntry("refresh_token_families.mfa_authenticated", "boolean")
                .containsEntry("audit_events.ip_address", "character varying")
                .containsEntry("mfa_configurations.pending_expires_at", "timestamp with time zone")
                .containsEntry("mfa_configurations.last_accepted_step", "bigint")
                .containsEntry("mfa_challenges.ticket_hash", "bytea")
                .containsEntry("mfa_challenges.purpose", "character varying")
                .containsEntry("mfa_challenges.expires_at", "timestamp with time zone");

        Integer ipLength = jdbcTemplate.queryForObject("""
                select character_maximum_length
                  from information_schema.columns
                 where table_schema = 'public'
                   and table_name = 'audit_events'
                   and column_name = 'ip_address'
                """, Integer.class);
        assertThat(ipLength).isEqualTo(45);
    }

    @Test
    void seededRolesAreAvailable() {
        assertThat(roleRepository.findByName("ROLE_USER")).isPresent();
        assertThat(roleRepository.findByName("ROLE_ADMIN")).isPresent();
        assertThat(roleRepository.findAllByOrderByNameAsc())
                .extracting(Role::getName)
                .containsExactly("ROLE_ADMIN", "ROLE_USER");
    }

    @Test
    void userRoundTripSupportsNullableEmailVerification() {
        User user = userRepository.saveAndFlush(
                new User("Alice@Example.com", BCRYPT_HASH, "Alice"));

        assertThat(user.getId()).isNotNull();
        assertThat(user.getStatus()).isEqualTo(AccountStatus.ACTIVE);
        assertThat(user.getEmailVerifiedAt()).isNull();
        assertThat(user.getPasswordChangedAt()).isNotNull();
        assertThat(user.getCreatedAt()).isNotNull();
        assertThat(user.getUpdatedAt()).isNotNull();

        User loaded = userRepository.findByEmailIgnoreCase("alice@example.com").orElseThrow();
        assertThat(loaded.getId()).isEqualTo(user.getId());
        assertThat(userRepository.existsByEmailIgnoreCase("ALICE@EXAMPLE.COM")).isTrue();
    }

    @Test
    void failedLoginCounterLocksOnlyAtThreshold() {
        User user = saveUser("lockout-query@example.com");
        Instant now = Instant.now();
        Instant lockedUntil = now.plus(Duration.ofMinutes(15));

        for (int attempt = 1; attempt <= 4; attempt++) {
            assertThat(userRepository.registerFailedLogin(user.getId(), 5, lockedUntil)).isEqualTo(1);
            User current = userRepository.findById(user.getId()).orElseThrow();
            assertThat(current.getFailedLoginAttempts()).isEqualTo(attempt);
            assertThat(current.getLockedUntil()).isNull();
        }

        assertThat(userRepository.registerFailedLogin(user.getId(), 5, lockedUntil)).isEqualTo(1);

        User locked = userRepository.findById(user.getId()).orElseThrow();
        assertThat(locked.getFailedLoginAttempts()).isEqualTo(5);
        assertThat(locked.getLockedUntil()).isAfter(now);
        assertThat(userRepository.clearExpiredLock(user.getId(), now)).isZero();
    }

    @Test
    void expiredLockAndSuccessfulLoginClearFailureState() {
        User user = saveUser("lockout-clear@example.com");
        Instant now = Instant.now();

        userRepository.registerFailedLogin(
                user.getId(), 1, now.minus(Duration.ofMinutes(1)));
        assertThat(userRepository.clearExpiredLock(user.getId(), now)).isEqualTo(1);
        assertThat(userRepository.findById(user.getId()).orElseThrow().getFailedLoginAttempts())
                .isZero();

        userRepository.registerFailedLogin(
                user.getId(), 5, now.plus(Duration.ofMinutes(15)));
        assertThat(userRepository.clearFailedLogins(user.getId())).isEqualTo(1);

        Instant loginAt = Instant.now();
        assertThat(userRepository.recordSuccessfulLogin(user.getId(), loginAt)).isEqualTo(1);

        User cleared = userRepository.findById(user.getId()).orElseThrow();
        assertThat(cleared.getFailedLoginAttempts()).isZero();
        assertThat(cleared.getLockedUntil()).isNull();
        assertThat(cleared.getLastLoginAt()).isNotNull();
    }

    @Test
    void duplicateEmailIsRejectedCaseInsensitively() {
        userRepository.saveAndFlush(new User("Case@Example.com", BCRYPT_HASH, null));

        assertThatThrownBy(() ->
                userRepository.saveAndFlush(new User("case@example.com", BCRYPT_HASH, null)))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void roleAssignmentsRoundTrip() {
        User user = saveUser("roles@example.com");
        Role userRole = roleRepository.findByName("ROLE_USER").orElseThrow();
        Role adminRole = roleRepository.findByName("ROLE_ADMIN").orElseThrow();

        userRoleRepository.saveAndFlush(new UserRole(user.getId(), userRole.getId()));
        userRoleRepository.saveAndFlush(new UserRole(user.getId(), adminRole.getId()));

        assertThat(userRoleRepository.findRoleNamesByUserId(user.getId()))
                .containsExactly("ROLE_ADMIN", "ROLE_USER");
        assertThat(userRoleRepository.existsByIdUserIdAndIdRoleId(user.getId(), adminRole.getId()))
                .isTrue();
        assertThat(userRoleRepository.deleteAllForUser(user.getId())).isEqualTo(2);
        assertThat(userRoleRepository.findAllByIdUserId(user.getId())).isEmpty();
    }

    @Test
    void refreshTokenFamilyAndRotationLifecycle() {
        User user = saveUser("refresh@example.com");
        Instant now = Instant.now();

        RefreshTokenFamily family = refreshTokenFamilyRepository.saveAndFlush(
                new RefreshTokenFamily(
                        user.getId(), now.plus(Duration.ofDays(30)), "203.0.113.10", "JUnit"));
        RefreshToken first = refreshTokenRepository.saveAndFlush(new RefreshToken(
                family.getId(), sha256Hex("refresh-token-1"), now.plus(Duration.ofDays(30)),
                "203.0.113.10", "JUnit"));
        refreshTokenRepository.saveAndFlush(new RefreshToken(
                family.getId(), sha256Hex("refresh-token-2"), now.plus(Duration.ofDays(30)),
                "203.0.113.10", "JUnit"));

        assertThat(refreshTokenRepository.findByTokenHash(sha256Hex("refresh-token-1"))).isPresent();
        assertThat(refreshTokenRepository.markUsed(first.getId(), now)).isEqualTo(1);
        assertThat(refreshTokenRepository.markUsed(first.getId(), now.plusSeconds(1))).isZero();
        assertThat(refreshTokenRepository.countByFamilyIdAndUsedAtIsNullAndRevokedAtIsNull(family.getId()))
                .isEqualTo(1);
        assertThat(refreshTokenRepository.revokeFamily(family.getId(), now.plusSeconds(2))).isEqualTo(2);
        assertThat(refreshTokenRepository.countByFamilyIdAndUsedAtIsNullAndRevokedAtIsNull(family.getId()))
                .isZero();

        assertThat(refreshTokenFamilyRepository.revokeAllActiveForUser(
                user.getId(), now.plusSeconds(3), RevocationReason.USER_LOGOUT)).isEqualTo(1);
        assertThat(refreshTokenFamilyRepository.countByUserIdAndRevokedAtIsNull(user.getId())).isZero();
    }

    @Test
    void refreshTokenRequiresExistingFamily() {
        assertThatThrownBy(() -> refreshTokenRepository.saveAndFlush(new RefreshToken(
                UUID.randomUUID(), sha256Hex("orphan-token"), Instant.now().plusSeconds(60), null, null)))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void mfaConfigurationStoresCiphertext() {
        User user = saveUser("mfa@example.com");
        byte[] secret = new byte[32];
        Arrays.fill(secret, (byte) 0x5A);

        mfaConfigurationRepository.saveAndFlush(
                new MfaConfiguration(user.getId(), secret, "test-v1"));

        MfaConfiguration loaded = mfaConfigurationRepository.findByUserId(user.getId()).orElseThrow();
        assertThat(loaded.getSecretCiphertext()).containsExactly(secret);
        assertThat(loaded.getSecretKeyId()).isEqualTo("test-v1");
        assertThat(loaded.isEnabled()).isFalse();
        assertThat(loaded.getConfirmedAt()).isNull();
        assertThat(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(user.getId())).isFalse();

        loaded.confirm(Instant.now());
        mfaConfigurationRepository.saveAndFlush(loaded);

        assertThat(mfaConfigurationRepository.existsByUserIdAndEnabledTrue(user.getId())).isTrue();
    }

    @Test
    void mfaConfigurationIsUniquePerUser() {
        User user = saveUser("mfa-duplicate@example.com");
        byte[] secret = new byte[32];

        mfaConfigurationRepository.saveAndFlush(
                new MfaConfiguration(user.getId(), secret, "test-v1"));

        assertThatThrownBy(() -> mfaConfigurationRepository.saveAndFlush(
                new MfaConfiguration(user.getId(), secret, "test-v1")))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void recoveryCodesAreRedeemedOnce() {
        User user = saveUser("recovery@example.com");
        byte[] hash = new byte[32];
        Arrays.fill(hash, (byte) 0x11);

        RecoveryCode code = recoveryCodeRepository.saveAndFlush(
                new RecoveryCode(user.getId(), hash));

        assertThat(recoveryCodeRepository.findByUserIdAndUsedAtIsNullOrderByCreatedAtAsc(user.getId()))
                .hasSize(1);
        assertThat(recoveryCodeRepository.markUsed(code.getId(), Instant.now())).isEqualTo(1);
        assertThat(recoveryCodeRepository.markUsed(code.getId(), Instant.now())).isZero();
        assertThat(recoveryCodeRepository.countByUserIdAndUsedAtIsNull(user.getId())).isZero();
    }

    @Test
    void recoveryCodeHashLengthIsEnforced() {
        User user = saveUser("recovery-short@example.com");

        assertThatThrownBy(() -> recoveryCodeRepository.saveAndFlush(
                new RecoveryCode(user.getId(), new byte[31])))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void auditEventStoresJsonbAndRejectsMutation() {
        User user = saveUser("audit@example.com");
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("action", "LOGIN");
        details.put("mfa", true);
        details.put("attempt", 1);

        AuditEvent event = auditEventRepository.saveAndFlush(new AuditEvent(
                "LOGIN_SUCCESS",
                AuditOutcome.SUCCESS,
                user.getId(),
                user.getEmail(),
                "203.0.113.20",
                "JUnit",
                "corr-1",
                details));

        AuditEvent loaded = auditEventRepository.findById(event.getId()).orElseThrow();
        assertThat(loaded.getDetails())
                .containsEntry("action", "LOGIN")
                .containsEntry("mfa", true)
                .containsEntry("attempt", 1);
        assertThat(loaded.getOutcome()).isEqualTo(AuditOutcome.SUCCESS);

        String action = jdbcTemplate.queryForObject(
                "select details->>'action' from audit_events where id = ?",
                String.class,
                event.getId());
        assertThat(action).isEqualTo("LOGIN");

        assertThatThrownBy(() -> jdbcTemplate.update(
                "update audit_events set event_type = 'TAMPERED' where id = ?", event.getId()))
                .isInstanceOf(DataAccessException.class)
                .hasMessageContaining("append-only");
    }

    private User saveUser(String email) {
        return userRepository.saveAndFlush(new User(email, BCRYPT_HASH, "Test User"));
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available", ex);
        }
    }
}
