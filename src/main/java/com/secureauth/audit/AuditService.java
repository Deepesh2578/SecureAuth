package com.secureauth.audit;

import com.secureauth.common.ClientRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Best-effort security audit façade with transaction-aware success events.
 *
 * <p>Semantics:</p>
 * <ul>
 *   <li><b>Success</b> events recorded inside an active transaction are deferred until that
 *       transaction commits. A rollback therefore cannot leave a misleading success record.
 *       Success events recorded with no active transaction are written immediately; callers
 *       must do so only after the business operation has committed.</li>
 *   <li><b>Failure</b> events are written immediately in an independent transaction so they
 *       survive a business rollback. They describe an attempted or rejected action, not a
 *       committed state change.</li>
 * </ul>
 *
 * <p>Audit persistence remains best-effort by explicit policy: a database failure is logged
 * at ERROR and never changes the authentication or business outcome. Consequently a success
 * event can still be lost if the audit database or process fails after commit. There is no
 * transactional outbox or guaranteed-delivery mechanism; see {@code docs/LIMITATIONS.md}.</p>
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final AuditRecordWriter writer;

    public AuditService(AuditRecordWriter writer) {
        this.writer = writer;
    }

    public void record(
            String eventType,
            AuditOutcome outcome,
            UUID userId,
            String actorEmail,
            ClientRequest client,
            Map<String, Object> details) {
        String safeEmail = truncate(actorEmail, 254);
        String ipAddress = client == null ? null : client.ipAddress();
        String userAgent = client == null ? null : client.userAgent();
        String correlationId = client == null ? null : client.correlationId();
        Map<String, Object> safeDetails = details == null
                ? Map.of()
                : new LinkedHashMap<>(details);

        if (outcome == AuditOutcome.SUCCESS
                && TransactionSynchronizationManager.isActualTransactionActive()
                && TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(
                    new TransactionSynchronization() {
                        @Override
                        public void afterCommit() {
                            persist(
                                    eventType,
                                    outcome,
                                    userId,
                                    safeEmail,
                                    ipAddress,
                                    userAgent,
                                    correlationId,
                                    safeDetails);
                        }
                    });
            return;
        }

        persist(
                eventType,
                outcome,
                userId,
                safeEmail,
                ipAddress,
                userAgent,
                correlationId,
                safeDetails);
    }

    private void persist(
            String eventType,
            AuditOutcome outcome,
            UUID userId,
            String actorEmail,
            String ipAddress,
            String userAgent,
            String correlationId,
            Map<String, Object> details) {
        try {
            writer.write(
                    eventType,
                    outcome,
                    userId,
                    actorEmail,
                    ipAddress,
                    userAgent,
                    correlationId,
                    details);
        } catch (RuntimeException ex) {
            log.error(
                    "Unable to persist audit event {} (correlationId={})",
                    eventType,
                    correlationId,
                    ex);
        }
    }

    private static String truncate(String value, int maximumLength) {
        if (value == null) {
            return null;
        }
        String trimmed = value.strip();
        if (trimmed.isEmpty()) {
            return null;
        }
        return trimmed.length() <= maximumLength ? trimmed : trimmed.substring(0, maximumLength);
    }
}
