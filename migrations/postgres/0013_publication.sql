-- The migration runner holds a transaction. Freeze old two-step writers
-- while reconciling snapshots created by earlier Worker versions.
LOCK TABLE writeups, public_pages IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE public_page_purges (
    id bigserial PRIMARY KEY,
    slug text NOT NULL UNIQUE
);
-- Earlier Workers could crash after changing the origin and before purging.
INSERT INTO public_page_purges (slug)
    SELECT slug FROM public_pages
    UNION SELECT body->>'slug' FROM writeups WHERE status IN ('published', 'withdrawn');

DELETE FROM public_pages p WHERE NOT EXISTS (
    SELECT 1 FROM writeups w WHERE w.tenant_id = p.tenant_id
      AND w.writeup_id = p.writeup_id AND w.status = 'published'
      AND w.version = p.version AND w.body->>'slug' = p.slug
);
-- A published write-up with no trustworthy snapshot needs a publisher to
-- rerun lint, disclosure checks and embargo calculation before serving it.
WITH repaired AS (
    UPDATE writeups w SET status = 'approved', version = version + 1,
        updated_at = (extract(epoch FROM now()) * 1000)::bigint,
        body = body || jsonb_build_object('status', 'approved', 'version', version + 1,
                   'updated_at', (extract(epoch FROM now()) * 1000)::bigint, 'published_at', NULL)
    WHERE status = 'published' AND NOT EXISTS (
        SELECT 1 FROM public_pages p WHERE p.tenant_id = w.tenant_id AND p.writeup_id = w.writeup_id
    )
    RETURNING *
)
INSERT INTO writeup_versions (tenant_id, writeup_id, version, action, actor_id, at, body)
    SELECT tenant_id, writeup_id, version, 'reconcile.publication', 'migration:0013', updated_at, body
    FROM repaired;

-- This also fences stale inserts from an older Worker during rolling deploy.
ALTER TABLE writeups ADD UNIQUE (tenant_id, writeup_id, version, status);
ALTER TABLE public_pages ADD COLUMN required_status text GENERATED ALWAYS AS ('published'::text) STORED;
ALTER TABLE public_pages ADD FOREIGN KEY (tenant_id, writeup_id, version, required_status)
    REFERENCES writeups (tenant_id, writeup_id, version, status) DEFERRABLE INITIALLY DEFERRED;
