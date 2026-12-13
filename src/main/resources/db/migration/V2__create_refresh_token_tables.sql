-- Refresh-token families and individual one-time refresh tokens.
-- Token values are never stored; token_hash holds a SHA-256 hex digest.

CREATE TABLE refresh_token_families (
    id                UUID         NOT NULL DEFAULT gen_random_uuid(),
    user_id           UUID         NOT NULL,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ  NOT NULL,
    revoked_at        TIMESTAMPTZ,
    revocation_reason VARCHAR(40),
    client_ip         VARCHAR(45),
    user_agent        VARCHAR(512),
    version           BIGINT       NOT NULL DEFAULT 0,
    CONSTRAINT pk_refresh_token_families PRIMARY KEY (id),
    CONSTRAINT fk_refresh_token_families_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT ck_refresh_token_families_expiry CHECK (expires_at > created_at),
    CONSTRAINT ck_refresh_token_families_revocation CHECK (
        (revoked_at IS NULL AND revocation_reason IS NULL)
        OR (revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
    )
);

CREATE INDEX ix_refresh_token_families_user_active
    ON refresh_token_families (user_id) WHERE revoked_at IS NULL;
CREATE INDEX ix_refresh_token_families_expires_at ON refresh_token_families (expires_at);

CREATE TABLE refresh_tokens (
    id                   UUID        NOT NULL DEFAULT gen_random_uuid(),
    family_id            UUID        NOT NULL,
    token_hash           VARCHAR(64) NOT NULL,
    issued_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ NOT NULL,
    used_at              TIMESTAMPTZ,
    revoked_at           TIMESTAMPTZ,
    replaced_by_token_id UUID,
    client_ip            VARCHAR(45),
    user_agent           VARCHAR(512),
    CONSTRAINT pk_refresh_tokens PRIMARY KEY (id),
    CONSTRAINT ux_refresh_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_refresh_tokens_family FOREIGN KEY (family_id) REFERENCES refresh_token_families (id) ON DELETE CASCADE,
    CONSTRAINT fk_refresh_tokens_replaced_by FOREIGN KEY (replaced_by_token_id) REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    CONSTRAINT ck_refresh_tokens_expiry CHECK (expires_at > issued_at)
);

CREATE INDEX ix_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX ix_refresh_tokens_family_active
    ON refresh_tokens (family_id) WHERE used_at IS NULL AND revoked_at IS NULL;
