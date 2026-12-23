CREATE TABLE audit_event (
    id UUID PRIMARY KEY,
    at TIMESTAMPTZ NOT NULL,
    actor VARCHAR(128) NOT NULL,
    actor_roles VARCHAR(256),
    source_ip VARCHAR(64),
    request_id VARCHAR(64),
    action VARCHAR(64) NOT NULL,
    target_type VARCHAR(64),
    target_id VARCHAR(128),
    outcome VARCHAR(16) NOT NULL,
    error_code VARCHAR(64),
    details TEXT
);

CREATE INDEX idx_audit_event_at ON audit_event (at DESC);
CREATE INDEX idx_audit_event_actor_action ON audit_event (actor, action, at DESC);

CREATE OR REPLACE FUNCTION reject_audit_event_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_event table is append-only; % operations are forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_event_immutable
    BEFORE UPDATE OR DELETE ON audit_event
    FOR EACH ROW
    EXECUTE FUNCTION reject_audit_event_mutation();

