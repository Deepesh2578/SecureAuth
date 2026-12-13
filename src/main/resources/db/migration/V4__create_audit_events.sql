-- Append-only security audit log.
-- user_id is intentionally not a foreign key so the audit record survives user deletion.

CREATE TABLE audit_events (
    id             UUID         NOT NULL DEFAULT gen_random_uuid(),
    occurred_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    event_type     VARCHAR(64)  NOT NULL,
    outcome        VARCHAR(16)  NOT NULL,
    user_id        UUID,
    actor_email    VARCHAR(254),
    ip_address     VARCHAR(45),
    user_agent     VARCHAR(512),
    correlation_id VARCHAR(64),
    details        JSONB,
    CONSTRAINT pk_audit_events PRIMARY KEY (id),
    CONSTRAINT ck_audit_events_outcome CHECK (outcome IN ('SUCCESS', 'FAILURE'))
);

CREATE INDEX ix_audit_events_occurred_at ON audit_events (occurred_at);
CREATE INDEX ix_audit_events_user_id ON audit_events (user_id);
CREATE INDEX ix_audit_events_event_type ON audit_events (event_type);

CREATE OR REPLACE FUNCTION prevent_audit_event_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

CREATE TRIGGER trg_audit_events_append_only
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION prevent_audit_event_mutation();
