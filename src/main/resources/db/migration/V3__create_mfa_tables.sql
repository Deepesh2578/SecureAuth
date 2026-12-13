-- TOTP configuration and single-use recovery codes.
-- TOTP secrets are stored encrypted; recovery codes are stored as fixed-length HMAC-SHA-256 hashes.

CREATE TABLE mfa_configurations (
    id                UUID        NOT NULL DEFAULT gen_random_uuid(),
    user_id           UUID        NOT NULL,
    secret_ciphertext BYTEA       NOT NULL,
    secret_key_id     VARCHAR(50) NOT NULL,
    enabled           BOOLEAN     NOT NULL DEFAULT FALSE,
    confirmed_at      TIMESTAMPTZ,
    last_used_at      TIMESTAMPTZ,
    failed_attempts   INTEGER     NOT NULL DEFAULT 0,
    locked_until      TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    version           BIGINT      NOT NULL DEFAULT 0,
    CONSTRAINT pk_mfa_configurations PRIMARY KEY (id),
    CONSTRAINT ux_mfa_configurations_user UNIQUE (user_id),
    CONSTRAINT fk_mfa_configurations_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_mfa_configurations_failed_attempts CHECK (failed_attempts >= 0),
    CONSTRAINT ck_mfa_configurations_enabled_confirmed CHECK (enabled = FALSE OR confirmed_at IS NOT NULL)
);

CREATE TABLE recovery_codes (
    id         UUID        NOT NULL DEFAULT gen_random_uuid(),
    user_id    UUID        NOT NULL,
    code_hash  BYTEA       NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_recovery_codes PRIMARY KEY (id),
    CONSTRAINT fk_recovery_codes_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ux_recovery_codes_user_hash UNIQUE (user_id, code_hash),
    CONSTRAINT ck_recovery_codes_hash_length CHECK (octet_length(code_hash) = 32)
);

CREATE INDEX ix_recovery_codes_user_unused ON recovery_codes (user_id) WHERE used_at IS NULL;
