package com.secureauth.token;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.CreationTimestamp;

/**
 * A refresh-token family groups all rotations of a single login session.
 * Revoking the family invalidates every descendant token.
 */
@Entity
@Table(name = "refresh_token_families")
public class RefreshTokenFamily {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "revocation_reason", length = 40)
    private RevocationReason revocationReason;

    @Column(name = "mfa_authenticated", nullable = false)
    private boolean mfaAuthenticated;

    @Column(name = "client_ip", length = 45)
    private String clientIp;

    @Column(name = "user_agent", length = 512)
    private String userAgent;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    protected RefreshTokenFamily() {
    }

    public RefreshTokenFamily(UUID userId, Instant expiresAt, String clientIp, String userAgent) {
        this(userId, expiresAt, clientIp, userAgent, false);
    }

    public RefreshTokenFamily(
            UUID userId, Instant expiresAt, String clientIp, String userAgent, boolean mfaAuthenticated) {
        this.userId = Objects.requireNonNull(userId, "userId");
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
        this.clientIp = clientIp;
        this.userAgent = userAgent;
        this.mfaAuthenticated = mfaAuthenticated;
    }

    public void revoke(Instant revokedAt, RevocationReason reason) {
        if (this.revokedAt != null) {
            return;
        }
        this.revokedAt = Objects.requireNonNull(revokedAt, "revokedAt");
        this.revocationReason = Objects.requireNonNull(reason, "reason");
    }

    public UUID getId() {
        return id;
    }

    public UUID getUserId() {
        return userId;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public RevocationReason getRevocationReason() {
        return revocationReason;
    }

    public boolean isMfaAuthenticated() {
        return mfaAuthenticated;
    }

    public String getClientIp() {
        return clientIp;
    }

    public String getUserAgent() {
        return userAgent;
    }

    public long getVersion() {
        return version;
    }
}
