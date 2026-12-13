-- Phase 6: durable MFA challenges and TOTP replay protection.
--
-- Challenge tickets are opaque 256-bit values. Only their SHA-256 digest is stored, so a
-- database leak cannot be used to complete an MFA challenge. Challenges are single-use
-- and expire independently of the login session.

ALTER TABLE mfa_configurations
    ADD COLUMN pending_expires_at TIMESTAMPTZ,
    ADD COLUMN last_accepted_step BIGINT;

ALTER TABLE mfa_configurations
    ADD CONSTRAINT ck_mfa_configurations_last_step
        CHECK (last_accepted_step IS NULL OR last_accepted_step >= 0);

CREATE TABLE mfa_challenges (
    id             UUID        NOT NULL DEFAULT gen_random_uuid(),
    user_id        UUID        NOT NULL,
    ticket_hash    BYTEA       NOT NULL,
    purpose        VARCHAR(16) NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    attempts       INTEGER     NOT NULL DEFAULT 0,
    consumed_at    TIMESTAMPTZ,
    client_ip      VARCHAR(45),
    user_agent     VARCHAR(512),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_mfa_challenges PRIMARY KEY (id),
    CONSTRAINT ux_mfa_challenges_ticket UNIQUE (ticket_hash),
    CONSTRAINT fk_mfa_challenges_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_mfa_challenges_purpose CHECK (purpose IN ('LOGIN', 'ENROLL')),
    CONSTRAINT ck_mfa_challenges_attempts CHECK (attempts >= 0),
    CONSTRAINT ck_mfa_challenges_hash_length CHECK (octet_length(ticket_hash) = 32)
);

CREATE INDEX ix_mfa_challenges_user ON mfa_challenges (user_id);
CREATE INDEX ix_mfa_challenges_expires_at ON mfa_challenges (expires_at);
