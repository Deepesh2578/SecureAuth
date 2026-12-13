package com.secureauth.mfa;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

/**
 * Per-user TOTP enrollment. The shared secret is stored as encrypted ciphertext.
 */
@Entity
@Table(name = "mfa_configurations")
public class MfaConfiguration {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false, unique = true)
    private UUID userId;

    @Column(name = "secret_ciphertext", nullable = false)
    private byte[] secretCiphertext;

    @Column(name = "secret_key_id", nullable = false, length = 50)
    private String secretKeyId;

    @Column(name = "enabled", nullable = false)
    private boolean enabled;

    @Column(name = "confirmed_at")
    private Instant confirmedAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "failed_attempts", nullable = false)
    private int failedAttempts;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    @Column(name = "pending_expires_at")
    private Instant pendingExpiresAt;

    @Column(name = "last_accepted_step")
    private Long lastAcceptedStep;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    protected MfaConfiguration() {
    }

    public MfaConfiguration(UUID userId, byte[] secretCiphertext, String secretKeyId) {
        this.userId = Objects.requireNonNull(userId, "userId");
        this.secretCiphertext = Objects.requireNonNull(secretCiphertext, "secretCiphertext").clone();
        this.secretKeyId = Objects.requireNonNull(secretKeyId, "secretKeyId");
    }

    public void confirm(Instant confirmedAt) {
        this.confirmedAt = Objects.requireNonNull(confirmedAt, "confirmedAt");
        this.enabled = true;
        this.pendingExpiresAt = null;
    }

    public void resetPending(byte[] secretCiphertext, String secretKeyId, Instant expiresAt) {
        this.secretCiphertext = Objects.requireNonNull(secretCiphertext, "secretCiphertext").clone();
        this.secretKeyId = Objects.requireNonNull(secretKeyId, "secretKeyId");
        this.pendingExpiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
        this.enabled = false;
        this.confirmedAt = null;
        this.lastAcceptedStep = null;
        this.failedAttempts = 0;
        this.lockedUntil = null;
    }

    public boolean isPendingExpired(Instant now) {
        return pendingExpiresAt != null && !pendingExpiresAt.isAfter(now);
    }

    public boolean isLocked(Instant now) {
        return lockedUntil != null && lockedUntil.isAfter(now);
    }

    public void markUsed(Instant usedAt) {
        this.lastUsedAt = Objects.requireNonNull(usedAt, "usedAt");
        this.failedAttempts = 0;
        this.lockedUntil = null;
    }

    public void markUsed(Instant usedAt, long acceptedStep) {
        markUsed(usedAt);
        this.lastAcceptedStep = acceptedStep;
    }

    public UUID getId() {
        return id;
    }

    public UUID getUserId() {
        return userId;
    }

    public byte[] getSecretCiphertext() {
        return secretCiphertext == null ? null : secretCiphertext.clone();
    }

    public void setSecretCiphertext(byte[] secretCiphertext) {
        this.secretCiphertext = secretCiphertext == null ? null : secretCiphertext.clone();
    }

    public String getSecretKeyId() {
        return secretKeyId;
    }

    public void setSecretKeyId(String secretKeyId) {
        this.secretKeyId = secretKeyId;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Instant getConfirmedAt() {
        return confirmedAt;
    }

    public void setConfirmedAt(Instant confirmedAt) {
        this.confirmedAt = confirmedAt;
    }

    public Instant getLastUsedAt() {
        return lastUsedAt;
    }

    public void setLastUsedAt(Instant lastUsedAt) {
        this.lastUsedAt = lastUsedAt;
    }

    public int getFailedAttempts() {
        return failedAttempts;
    }

    public void setFailedAttempts(int failedAttempts) {
        this.failedAttempts = failedAttempts;
    }

    public Instant getLockedUntil() {
        return lockedUntil;
    }

    public void setLockedUntil(Instant lockedUntil) {
        this.lockedUntil = lockedUntil;
    }

    public Instant getPendingExpiresAt() {
        return pendingExpiresAt;
    }

    public void setPendingExpiresAt(Instant pendingExpiresAt) {
        this.pendingExpiresAt = pendingExpiresAt;
    }

    public Long getLastAcceptedStep() {
        return lastAcceptedStep;
    }

    public void setLastAcceptedStep(Long lastAcceptedStep) {
        this.lastAcceptedStep = lastAcceptedStep;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public long getVersion() {
        return version;
    }
}
