package com.secureauth.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.Immutable;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Immutable security audit record. A database trigger additionally rejects
 * UPDATE and DELETE statements against the table.
 */
@Entity
@Immutable
@Table(name = "audit_events")
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    @Column(name = "event_type", nullable = false, updatable = false, length = 64)
    private String eventType;

    @Enumerated(EnumType.STRING)
    @Column(name = "outcome", nullable = false, updatable = false, length = 16)
    private AuditOutcome outcome;

    @Column(name = "user_id", updatable = false)
    private UUID userId;

    @Column(name = "actor_email", updatable = false, length = 254)
    private String actorEmail;

    @Column(name = "ip_address", updatable = false, length = 45)
    private String ipAddress;

    @Column(name = "user_agent", updatable = false, length = 512)
    private String userAgent;

    @Column(name = "correlation_id", updatable = false, length = 64)
    private String correlationId;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "details", columnDefinition = "jsonb", updatable = false)
    private Map<String, Object> details;

    protected AuditEvent() {
    }

    public AuditEvent(
            String eventType,
            AuditOutcome outcome,
            UUID userId,
            String actorEmail,
            String ipAddress,
            String userAgent,
            String correlationId,
            Map<String, Object> details) {
        this(Instant.now(), eventType, outcome, userId, actorEmail, ipAddress, userAgent, correlationId, details);
    }

    public AuditEvent(
            Instant occurredAt,
            String eventType,
            AuditOutcome outcome,
            UUID userId,
            String actorEmail,
            String ipAddress,
            String userAgent,
            String correlationId,
            Map<String, Object> details) {
        this.occurredAt = occurredAt == null ? Instant.now() : occurredAt;
        this.eventType = Objects.requireNonNull(eventType, "eventType");
        this.outcome = Objects.requireNonNull(outcome, "outcome");
        this.userId = userId;
        this.actorEmail = actorEmail;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
        this.correlationId = correlationId;
        this.details = details == null ? null : new LinkedHashMap<>(details);
    }

    public UUID getId() {
        return id;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public String getEventType() {
        return eventType;
    }

    public AuditOutcome getOutcome() {
        return outcome;
    }

    public UUID getUserId() {
        return userId;
    }

    public String getActorEmail() {
        return actorEmail;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public String getCorrelationId() {
        return correlationId;
    }

    public Map<String, Object> getDetails() {
        return details == null ? null : new LinkedHashMap<>(details);
    }
}
