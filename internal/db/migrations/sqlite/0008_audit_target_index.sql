-- Index target_user_id for per-user audit log queries
CREATE INDEX IF NOT EXISTS idx_v2_audit_events_target_id ON v2_audit_events(target_user_id, id DESC);
