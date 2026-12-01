-- On a large live table, create this exact index CONCURRENTLY outside the
-- migration transaction first so capture ingestion can continue during its build.
-- The sender registry resolves the final fingerprint within these ties.
CREATE INDEX IF NOT EXISTS capture_events_tenant_page ON capture_events
    (tenant_id, ts, event_id COLLATE "C", source_kind COLLATE "C");
