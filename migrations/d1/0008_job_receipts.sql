-- A receipt, its projection and the audit handoff commit in the same statement.
ALTER TABLE decoys ADD COLUMN deadline_stopped_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decoys ADD COLUMN applied_job_seq INTEGER NOT NULL DEFAULT 0;
-- Preserve insertion order even when UUIDs sort backwards or Worker clocks disagree.
ALTER TABLE jobs ADD COLUMN queue_seq INTEGER;
UPDATE jobs SET queue_seq = rowid;
CREATE UNIQUE INDEX jobs_by_decoy_seq ON jobs(decoy_id, queue_seq);
CREATE TRIGGER assign_job_seq AFTER INSERT ON jobs BEGIN
    UPDATE jobs SET queue_seq = 1 + coalesce((SELECT max(queue_seq) FROM jobs
        WHERE decoy_id = NEW.decoy_id), 0) WHERE id = NEW.id;
END;
UPDATE decoys SET applied_job_seq = coalesce((SELECT max(queue_seq) FROM jobs
    WHERE jobs.decoy_id = decoys.id AND status = 'succeeded' AND kind IN
        ('decoy.create','decoy.rotate','decoy.reset','decoy.start','decoy.stop',
         'decoy.destroy','decoy.mark_compromised')), 0);
CREATE TABLE job_receipts (
    job_id TEXT PRIMARY KEY REFERENCES jobs(id),
    result TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('succeeded','rejected','failed')),
    target_state TEXT,
    generation INTEGER NOT NULL,
    dry_run INTEGER NOT NULL,
    completed_at INTEGER NOT NULL,
    audit TEXT
);
CREATE INDEX job_receipts_undelivered ON job_receipts(completed_at) WHERE audit IS NOT NULL;

CREATE TRIGGER apply_job_receipt AFTER INSERT ON job_receipts BEGIN
    UPDATE jobs SET status = NEW.status, leased_until = NULL WHERE id = NEW.job_id;
    UPDATE decoys SET state = CASE WHEN NEW.target_state = 'healthy' AND
        deadline_stopped_generation >= NEW.generation THEN 'stopped' ELSE NEW.target_state END, generation = NEW.generation,
        dry_run = NEW.dry_run, updated_at = NEW.completed_at,
        applied_job_seq = (SELECT queue_seq FROM jobs WHERE id = NEW.job_id)
    WHERE NEW.target_state IS NOT NULL AND id = (SELECT decoy_id FROM jobs WHERE id = NEW.job_id);
END;

-- Only repair rows whose signed create could never pass the host artefact gate.
-- A replay rejection of a runnable job can follow successful execution.
UPDATE jobs SET status = 'rejected', leased_until = NULL
WHERE kind = 'decoy.create' AND status IN ('queued','leased')
  AND json_extract(params,'$.artefact') IS NULL;
UPDATE decoys SET state = 'failed'
WHERE state = 'pending' AND EXISTS (SELECT 1 FROM jobs WHERE decoy_id = decoys.id
  AND kind = 'decoy.create' AND status = 'rejected' AND json_extract(params,'$.artefact') IS NULL)
  AND NOT EXISTS (SELECT 1 FROM jobs WHERE decoy_id = decoys.id AND kind <> 'decoy.create');

-- A queued rebuild has not yet been signed or delivered. Already leased jobs
-- retain the generation the host actually received.
UPDATE jobs SET params = json_set(params, '$.generation',
  (SELECT generation FROM decoys WHERE id = jobs.decoy_id) +
  (SELECT count(*) FROM jobs prior WHERE prior.decoy_id = jobs.decoy_id
    AND prior.kind IN ('decoy.rotate','decoy.reset') AND prior.status = 'queued'
    AND prior.queue_seq <= jobs.queue_seq))
WHERE kind IN ('decoy.rotate','decoy.reset') AND status = 'queued' AND params IS NOT NULL;

-- Allocate generation when the job is queued. Concurrent or abandoned rebuilds
-- must never share the same evidence identity. Gaps are intentional.
CREATE TRIGGER reserve_rebuild_generation AFTER INSERT ON jobs
WHEN NEW.kind IN ('decoy.rotate', 'decoy.reset') AND NEW.params IS NOT NULL BEGIN
    UPDATE jobs SET params = json_set(params, '$.generation', 1 + max(
        (SELECT generation FROM decoys WHERE id = NEW.decoy_id),
        coalesce((SELECT max(json_extract(prior.params, '$.generation')) FROM jobs prior
          WHERE prior.decoy_id = NEW.decoy_id AND prior.id <> NEW.id
            AND prior.kind IN ('decoy.rotate', 'decoy.reset')), 0)))
    WHERE id = NEW.id;
END;

-- Previous versions assigned a job and placed its decoy in separate calls.
-- Recover a missing owner only when existing leases agree on one host.
UPDATE decoys SET host_id = (SELECT min(host_id) FROM jobs WHERE decoy_id = decoys.id AND status = 'leased')
WHERE host_id IS NULL AND 1 = (SELECT count(DISTINCT host_id) FROM jobs
    WHERE decoy_id = decoys.id AND tenant_id = decoys.tenant_id AND status = 'leased');

-- Place the decoy in the same transaction that leases its first job.
CREATE TRIGGER place_leased_decoy AFTER UPDATE OF status ON jobs
WHEN NEW.status = 'leased' BEGIN
    UPDATE decoys SET host_id = NEW.host_id
    WHERE id = NEW.decoy_id AND tenant_id = NEW.tenant_id AND host_id IS NULL;
END;
