-- Remember each decoy's authenticated senders even after individual envelopes age
-- out. This selects stable attempt IDs independent of a reader's window.
-- Trigger installation and backfill share a transaction. Schedule the initial
-- retained-evidence scan during a quiet interval because capture writes wait.
CREATE TABLE IF NOT EXISTS capture_decoy_senders (
    tenant_id text NOT NULL,
    decoy_id text NOT NULL,
    source_kind text NOT NULL,
    source_id text NOT NULL,
    fingerprint bytea NOT NULL,
    UNIQUE (tenant_id, decoy_id, source_kind, fingerprint),
    PRIMARY KEY (tenant_id, decoy_id, source_kind, source_id)
);
CREATE OR REPLACE FUNCTION record_capture_sender() RETURNS trigger AS $$
BEGIN
    INSERT INTO capture_decoy_senders VALUES (NEW.tenant_id, NEW.decoy_id, NEW.source_kind, NEW.source_id,
        sha256(convert_to(NEW.tenant_id, 'UTF8') || decode('00', 'hex') || convert_to(NEW.source_id, 'UTF8')))
    ON CONFLICT (tenant_id, decoy_id, source_kind, source_id) DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER capture_event_sender AFTER INSERT ON capture_events
    FOR EACH ROW EXECUTE FUNCTION record_capture_sender();

INSERT INTO capture_decoy_senders
    SELECT DISTINCT tenant_id, decoy_id, source_kind, source_id,
        sha256(convert_to(tenant_id, 'UTF8') || decode('00', 'hex') || convert_to(source_id, 'UTF8'))
    FROM capture_events
    ON CONFLICT (tenant_id, decoy_id, source_kind, source_id) DO NOTHING;
