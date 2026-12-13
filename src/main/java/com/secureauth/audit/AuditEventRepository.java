package com.secureauth.audit;

import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.repository.Repository;

/**
 * Deliberately narrow append-only repository: no delete or update operations are exposed.
 */
public interface AuditEventRepository extends Repository<AuditEvent, UUID> {

    AuditEvent save(AuditEvent event);

    AuditEvent saveAndFlush(AuditEvent event);

    Optional<AuditEvent> findById(UUID id);

    Page<AuditEvent> findAllByOrderByOccurredAtDesc(Pageable pageable);

    Page<AuditEvent> findByUserIdOrderByOccurredAtDesc(UUID userId, Pageable pageable);

    long countByOutcome(AuditOutcome outcome);

    long count();
}
