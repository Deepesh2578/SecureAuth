package com.secureauth.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import com.secureauth.common.ClientRequest;
import com.secureauth.user.User;
import com.secureauth.user.UserRepository;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Verifies audit transaction semantics against real PostgreSQL transactions.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@ActiveProfiles("test")
@Testcontainers
@Import(AuditTransactionIT.ProbeConfiguration.class)
class AuditTransactionIT {

    private static final String PASSWORD = "Audit-Probe-Password-9";

    @Container
    @ServiceConnection
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:17-alpine");

    @Autowired
    private AuditTransactionProbe probe;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void committedSuccessWritesExactlyOneEventWithAttribution() {
        String email = uniqueEmail("audit-commit");
        String correlationId = "audit-commit-" + UUID.randomUUID();

        probe.succeed(email, "AUDIT_PROBE_SUCCESS", correlationId, "probe-detail");

        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();
        assertThat(auditCount("AUDIT_PROBE_SUCCESS", correlationId)).isEqualTo(1);

        AuditEvent event = auditEvent("AUDIT_PROBE_SUCCESS", correlationId);
        assertThat(event.getOutcome()).isEqualTo(AuditOutcome.SUCCESS);
        assertThat(event.getUserId()).isEqualTo(user.getId());
        assertThat(event.getActorEmail()).isEqualTo(email);
        assertThat(event.getCorrelationId()).isEqualTo(correlationId);
        assertThat(event.getIpAddress()).isEqualTo("203.0.113.44");
        assertThat(event.getUserAgent()).isEqualTo("JUnit-Audit");
        String probe = jdbcTemplate.queryForObject(
                "select details ->> 'probe' from audit_events"
                        + " where event_type = ? and correlation_id = ?",
                String.class,
                "AUDIT_PROBE_SUCCESS",
                correlationId);
        assertThat(probe).isEqualTo("probe-detail");
    }

    @Test
    void successEventIsNotWrittenWhenBusinessTransactionRollsBack() {
        String email = uniqueEmail("audit-rollback");
        String correlationId = "audit-rollback-" + UUID.randomUUID();

        assertThatCode(() -> probe.succeedThenRollback(email, "AUDIT_PROBE_SUCCESS", correlationId))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("probe rollback");

        assertThat(userRepository.findByEmailIgnoreCase(email)).isEmpty();
        assertThat(auditCount("AUDIT_PROBE_SUCCESS", correlationId)).isZero();
    }

    @Test
    void failureEventSurvivesBusinessTransactionRollback() {
        String email = uniqueEmail("audit-failure");
        String correlationId = "audit-failure-" + UUID.randomUUID();

        assertThatCode(() -> probe.failThenRollback(email, "AUDIT_PROBE_FAILURE", correlationId))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("probe rollback");

        assertThat(userRepository.findByEmailIgnoreCase(email)).isEmpty();
        assertThat(auditCount("AUDIT_PROBE_FAILURE", correlationId)).isEqualTo(1);
        assertThat(auditEvent("AUDIT_PROBE_FAILURE", correlationId).getOutcome())
                .isEqualTo(AuditOutcome.FAILURE);
    }

    @Test
    void retriedTransactionWritesOnlyTheCommittedSuccessEvent() {
        String email = uniqueEmail("audit-retry");
        String correlationId = "audit-retry-" + UUID.randomUUID();

        probe.rollbackAttemptThenCommit(email, "AUDIT_PROBE_SUCCESS", correlationId);

        assertThat(userRepository.findByEmailIgnoreCase(email)).isPresent();
        assertThat(auditCount("AUDIT_PROBE_SUCCESS", correlationId)).isEqualTo(1);
    }

    @Test
    void auditPersistenceFailureDoesNotRollBackBusinessOperation() {
        String email = uniqueEmail("audit-unavailable");
        String correlationId = "audit-unavailable-" + UUID.randomUUID();

        assertThatCode(() -> probe.succeedWithUnwritableAudit(email, correlationId))
                .doesNotThrowAnyException();

        assertThat(userRepository.findByEmailIgnoreCase(email)).isPresent();
        Long failedEvents = jdbcTemplate.queryForObject(
                "select count(*) from audit_events where correlation_id = ?",

                Long.class,
                correlationId);
        assertThat(failedEvents).isZero();
    }

    private long auditCount(String eventType, String correlationId) {
        Long count = jdbcTemplate.queryForObject(
                "select count(*) from audit_events where event_type = ? and correlation_id = ?",
                Long.class,
                eventType,
                correlationId);
        return count == null ? 0 : count;
    }

    private AuditEvent auditEvent(String eventType, String correlationId) {
        return jdbcTemplate.queryForObject(
                "select * from audit_events where event_type = ? and correlation_id = ?",
                (resultSet, rowNumber) -> {
                    AuditEvent event = new AuditEvent(
                            resultSet.getTimestamp("occurred_at").toInstant(),
                            resultSet.getString("event_type"),
                            AuditOutcome.valueOf(resultSet.getString("outcome")),
                            resultSet.getObject("user_id", UUID.class),
                            resultSet.getString("actor_email"),
                            resultSet.getString("ip_address"),
                            resultSet.getString("user_agent"),
                            resultSet.getString("correlation_id"),
                            Map.of());
                    return event;
                },
                eventType,
                correlationId);
    }

    private static String uniqueEmail(String prefix) {
        return prefix + "-" + UUID.randomUUID() + "@example.com";
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class ProbeConfiguration {

        @Bean
        AuditTransactionProbe auditTransactionProbe(
                UserRepository userRepository,
                PasswordEncoder passwordEncoder,
                AuditService auditService,
                PlatformTransactionManager transactionManager) {
            return new AuditTransactionProbe(
                    userRepository, passwordEncoder, auditService, transactionManager);
        }
    }

    /**
     * Test-only component that performs a business write and an audit write inside the same
     * transaction so commit and rollback behaviour can be observed with real persistence.
     */
    static class AuditTransactionProbe {

        private final UserRepository userRepository;
        private final PasswordEncoder passwordEncoder;
        private final AuditService auditService;
        private final TransactionTemplate transactionTemplate;

        AuditTransactionProbe(
                UserRepository userRepository,
                PasswordEncoder passwordEncoder,
                AuditService auditService,
                PlatformTransactionManager transactionManager) {
            this.userRepository = userRepository;
            this.passwordEncoder = passwordEncoder;
            this.auditService = auditService;
            this.transactionTemplate = new TransactionTemplate(transactionManager);
        }

        @Transactional
        public void succeed(String email, String eventType, String correlationId, String detail) {
            User user = createUser(email);
            auditService.record(
                    eventType,
                    AuditOutcome.SUCCESS,
                    user.getId(),
                    email,
                    client(correlationId),
                    Map.of("probe", detail));
        }

        @Transactional
        public void succeedThenRollback(String email, String eventType, String correlationId) {
            User user = createUser(email);
            auditService.record(
                    eventType,
                    AuditOutcome.SUCCESS,
                    user.getId(),
                    email,
                    client(correlationId),
                    Map.of("probe", "rollback"));
            throw new IllegalStateException("probe rollback");
        }

        @Transactional
        public void failThenRollback(String email, String eventType, String correlationId) {
            User user = createUser(email);
            auditService.record(
                    eventType,
                    AuditOutcome.FAILURE,
                    user.getId(),
                    email,
                    client(correlationId),
                    Map.of("probe", "rollback"));
            throw new IllegalStateException("probe rollback");
        }

        @Transactional
        public void succeedWithUnwritableAudit(String email, String correlationId) {
            User user = createUser(email);
            // Exceeds audit_events.event_type VARCHAR(64), forcing a real persistence failure.
            auditService.record(
                    "AUDIT_PROBE_" + "X".repeat(64),
                    AuditOutcome.SUCCESS,
                    user.getId(),
                    email,
                    client(correlationId),
                    Map.of("probe", "unwritable"));
        }

        public void rollbackAttemptThenCommit(
                String email, String eventType, String correlationId) {
            transactionTemplate.executeWithoutResult(status -> {
                User user = createUser(email);
                auditService.record(
                        eventType,
                        AuditOutcome.SUCCESS,
                        user.getId(),
                        email,
                        client(correlationId),
                        Map.of("probe", "first-attempt"));
                status.setRollbackOnly();
            });

            transactionTemplate.executeWithoutResult(status -> {
                User user = createUser(email);
                auditService.record(
                        eventType,
                        AuditOutcome.SUCCESS,
                        user.getId(),
                        email,
                        client(correlationId),
                        Map.of("probe", "committed-attempt"));
            });
        }

        private User createUser(String email) {
            return userRepository.saveAndFlush(
                    new User(email, passwordEncoder.encode(PASSWORD), "Audit Probe"));
        }

        private static ClientRequest client(String correlationId) {
            return new ClientRequest("203.0.113.44", "JUnit-Audit", correlationId);
        }
    }
}
