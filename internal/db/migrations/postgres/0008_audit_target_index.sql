-- A user's audit log also lists the events that target them without an actor, such as failed logins with one of their passkeys
CREATE INDEX IF NOT EXISTS idx_v2_audit_events_target_id ON v2_audit_events(target_user_id, id DESC);
