package com.secureauth.audit;

import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes one audit row in an independent transaction. Kept separate from {@link
 * AuditService} so a database failure can be caught after the transaction has completed
 * rather than leaving the caller's transaction rollback-only.
 */
@Service
public class AuditRecordWriter {

    private final AuditEventRepository repository;

    public AuditRecordWriter(AuditEventRepository repository) {
        this.repository = repository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void write(
            String eventType,
            AuditOutcome outcome,
            UUID userId,
            String actorEmail,
            String ipAddress,
            String userAgent,
            String correlationId,
            Map<String, Object> details) {
        repository.saveAndFlush(new AuditEvent(
                eventType,
                outcome,
                userId,
                actorEmail,
                ipAddress,
                userAgent,
                correlationId,
                details));
    }
}
