# Central backend on Cloudflare Workers

Status: Draft for the MVP. Owner: #7. The platform decision is ADR 0009 (#40), [ADR 0009](../adr/0009-axum-workers-and-front-end.md). Related: #21 (API), #31 (ingest auth), #41 (host agent).

The central backend is the trusted side of Foiled. It runs entirely on Cloudflare Workers and Cloudflare data services:

- `foiled-api`: the Axum API Worker in `crates/api` (Rust, workers-rs). It serves the control-plane API, the ingest endpoints for sandbox hosts and edge sensors, and the Queue consumer.
- `foiled-web`: the operator console Worker in `web/` (React Router on Workers with static assets). It calls `foiled-api` over a Service Binding.
- `foiled-public`: the public exploit pages (#35). The radar is trusted-side only. The same `web/` build deployed with `FOILED_SURFACE=public` (`pnpm build --mode public`, then `cf deploy --prebuilt`), no Cloudflare Access, and a surface guard that serves only the public paths ([ADR 0011](../adr/0011-public-pages-on-the-web-worker.md), [research-writeups.md](../research-writeups.md#public-site)). It calls only the unauthenticated `/v0/public/*` API routes, and limits each client with a Workers Rate Limiting binding (`PUBLIC_RATE_LIMIT`).

Decoys never run here. They run on sandbox hosts ([vps.md](vps.md)), driven by the host agent (#41).

## Assumptions

- **Workers Paid plan.** The Free plan's 10 ms CPU per request is too tight for confidence scoring and exports (#40). No Enterprise-only feature is on the MVP path; mTLS uses the Cloudflare-managed CA, which is available on all plans.
- A domain in a Cloudflare zone for the control-plane hostnames. Decoys use a separate domain ([cloudflare.md](cloudflare.md)).
- A Postgres database reachable from Hyperdrive. Picking a Postgres host is out of scope (#40).

## This repository never deploys

- CI has no Cloudflare credentials and no deploy job ([docs/ci.md](../ci.md)). It builds and tests only. A pull request that adds a deploy step or a Cloudflare secret to CI will be rejected.
- No Cloudflare account ID, zone name, route, real hostname, resource ID or token lives in the tree. The committed Wrangler configs hold binding names and placeholders only.
- Deploys are a manual operator action from the operator's own machine, with their own scoped token, as described below.

## Bindings

Every binding the Workers use, with the issue that owns the code that reads or writes it. ADR 0009 (#40) owns the binding names and the Wrangler config shape.

| Worker | Binding | Type | Resource name (example) | Owning issue | What it is for |
| --- | --- | --- | --- | --- | --- |
| `foiled-api` | `DB` | D1 database | `foiled-config` | #21 (also #5 catalogue, #31 sensor and host registry) | Config, decoy catalogue, tenants, users and roles, sensor and host registry with certificate fingerprints. |
| `foiled-api` | `HYPERDRIVE` | Hyperdrive config | `foiled-pg` | #25 (also #21 audit, #27, #33, #34, #35) | Pooled connection to Postgres: attempts, IOCs, campaigns, confidence evidence, review queue, audit log, radar rollups. |
| `foiled-api` | `INGEST` | Queue producer | `foiled-ingest` | #9 (envelope format), #31 (ingest auth) | Accepted capture envelopes and attempt summaries from hosts and sensors, and correlation jobs (#28). |
| `foiled-api` | (consumer, no binding name) | Queue consumer | `foiled-ingest`, dead letters to `foiled-ingest-dlq` | #9 | Validates and writes envelopes to Postgres, fans out to `LIVE_STREAM` and `RADAR`, and sends observables to `ENRICH`. |
| `foiled-api` | `ENRICH` | Queue producer | `foiled-enrich` | #11 | Observables to enrich, one message per tenant and observable ([enrichment.md](../enrichment.md#pipeline)). |
| `foiled-api` | (consumer, no binding name) | Queue consumer | `foiled-enrich`, dead letters to `foiled-enrich-dlq` | #11 | Answers `local_asn` and asks ThreatSieve in batched lookups within D1 rate-limit budgets, and writes `enrich_cache`. The same Worker serves both queues and dispatches on the queue name. |
| `foiled-api` | `THREATSIEVE` (opt-in, not in the committed config) | Service Binding to ThreatSieve | `threatsieve-api-production` | #11, #29 | `POST /v1/lookup` for enrichment ([enrichment.md](../enrichment.md#threatsieve)), and the actor catalogue import (`GET /v1/actors`, `/v1/campaigns`, `/v1/entities`) when `configs/actor-catalogue.yaml` enables it ([actor-attribution.md](../actor-attribution.md#threatsieve)). Add it only in your private config, after ThreatSieve is deployed (see [Optional: ThreatSieve](#optional-threatsieve)). Without it, enrichment runs on `local_asn` alone. |
| `foiled-api` | (cron trigger, no binding name) | Cron Trigger | `17 * * * *` | #16, #11 | Hourly purge of expired `enrich_cache` rows, rows past their retention cap, and stale `enrich_failures` rows, at most 500 per statement per run. |
| `foiled-api` | (cron trigger, no binding name) | Cron Trigger | `*/15 * * * *` | #13 | The TAXII object log materialiser: one bounded tick over tenants with recent events ([intel-outputs.md](../intel-outputs.md#taxii-21)). The scheduled handler tells the two schedules apart. |
| `foiled-api` | `EVIDENCE` | R2 bucket | `foiled-evidence` | #9 (retention #16) | Pcaps, file diffs, quarantined payloads and export bundles by `payload_ref`. Private: no public bucket URL, no custom domain. |
| `foiled-api` | `LIVE_STREAM` | Durable Object namespace (class `LiveStream`) | migration tag `v1` | #14 | Live attempt stream to console clients over hibernating WebSockets. |
| `foiled-api` | `AI` | Workers AI, called through AI Gateway (`AI_GATEWAY_ID` var) | gateway created in the dashboard | #28 | LLM correlation, with the logging policy from #16 and #28. |
| `foiled-api` | `RADAR` | Analytics Engine dataset | `foiled_radar` | #35 | High-volume radar counters (3 months retention). |
| `foiled-api` | `CF_CACHE_PURGE_API_TOKEN` (optional) | #35 | Cloudflare API token with only *Zone, Cache Purge* on the public site zone. Purges withdrawn pages; without it they leave caches within 60 seconds ([research-writeups.md](../research-writeups.md#caching-and-withdrawal)). |
| `foiled-web` | `API` | Service Binding to `foiled-api` | `foiled-api` | #14 (decision in #40) | Every console call to the API. No public API call from the browser is needed. |
| `foiled-public` | `API` | Service Binding to `foiled-api` | `foiled-api` | #35 | Reads published, confidence-gated data only: the loaders refuse any API path outside `/v0/public/`, and those routes take no credentials ([research-writeups.md](../research-writeups.md#what-the-public-routes-can-read)). Sends the visitor's address with `PUBLIC_BINDING_SECRET` so the API limits per visitor ([Public binding secret](#public-binding-secret)). |

Vars (not secrets, still kept out of the tree where they identify the account):

| Worker | Var | Owning issue | Notes |
| --- | --- | --- | --- |
| `foiled-api` | `AI_GATEWAY_ID` | #28 | Placeholder in the committed config. |
| `foiled-api` | `CF_ZONE_ID` | #31 | The ingest zone, for client certificate issue and revocation ([edge-sensor.md](edge-sensor.md)). |
| `foiled-api` | `PUBLISHER_TENANTS` | #35 | Comma separated tenant ids whose operators may publish public exploit pages. Unset means nobody can publish. |
| `foiled-api` | `RESEARCH_TENANTS` | #35 | Comma separated tenant ids the operator runs as research. Only their decoys count as research sensors on the radar and for public IOCs; every other tenant's decoys need an opt-in ([radar.md](../radar.md#research-and-edge)). |
| `foiled-api` | `PUBLIC_SITE_ORIGIN`, `PUBLIC_ZONE_ID` | #35 | The public site origin (`https://...`) and its zone, for purging page URLs on publish and withdrawal. |
| `foiled-web`, `foiled-public` | `FOILED_SURFACE` | #35 | `console` or `public`. Anything other than `console` serves only the public paths ([ADR 0011](../adr/0011-public-pages-on-the-web-worker.md)). |

## Secrets

Secrets are Worker secrets set with `wrangler secret put`, and nothing else. They are never in the repo, never in `wrangler.jsonc` `vars`, never passed as command-line arguments, and never in CI. For local development, Wrangler reads `.dev.vars`, which is git-ignored; use fake values there.

```sh
cd crates/api
wrangler secret put JOB_SIGNING_KEY   # prompts for the value; nothing lands in shell history
```

Proposed names. The owning issue finalises each one.

| Worker | Secret | Owning issue | Purpose |
| --- | --- | --- | --- |
| `foiled-api` | `JOB_SIGNING_KEY` | #41 | Private key that signs host jobs. Hosts hold only the public key. |
| `foiled-api` | `CF_CLIENT_CERT_API_TOKEN` | #31 | Cloudflare API token with only *Zone, SSL and Certificates, Edit* on the ingest zone. Signs enrolment and renewal CSRs with the Cloudflare-managed CA and revokes certificates. Without it enrolment is disabled; ingest still works. |
| `foiled-api` | `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | #9 | R2 API token, scoped to the `foiled-evidence` bucket with object read and write only, used to mint short-lived single-object upload URLs. The R2 binding cannot presign. |
| `foiled-api` | `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` | #21, #14 | Reserved for Access JWT validation in the API Worker, which is not built yet (see [Entry points and auth](#entry-points-and-auth)). Not strictly secret, but they identify your account, so they stay out of the tree. |
| `foiled-api` | `TOKEN_PEPPER` | #21 | Pepper for hashing API tokens at rest in D1. |
| `foiled-api` | `THREATSIEVE_API_KEY` | #11 | A ThreatSieve API key with scope `intel:read` only. Read by the `foiled-enrich` consumer and sent only over the `THREATSIEVE` Service Binding as a bearer token. Source keys (GreyNoise, CrowdSec and so on) live in ThreatSieve, not here ([enrichment.md](../enrichment.md#deploying-the-consumer)). |
| `foiled-api` | `LLM_PROVIDER_API_KEY` (if an external model is used) | #28 | Key for an external model behind AI Gateway. |
| `foiled-api` | `SHODAN_API_KEY` (optional) | #18 | Operator-supplied Shodan key for the Honeyscore self-check. Only set it if you enable the check ([fingerprint-resistance.md](../fingerprint-resistance.md)). |
| `foiled-web` | `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` | #14 | Same Access check in the console Worker, on every request. Required: without them the console refuses every request unless `CONSOLE_ENV=development` (local only) ([console.md](../ui/console.md#sign-in-and-sessions)). |
| `foiled-web` | `SESSION_SECRET` | #14 | At least 32 random characters. Encrypts the operator session cookie that holds the API token. Sign-in is refused without it; rotating it signs everyone out. |
| `foiled-api`, `foiled-public` | `PUBLIC_BINDING_SECRET` | #92 | At least 32 random printable ASCII characters without whitespace, the **same value on both Workers**. See [Public binding secret](#public-binding-secret). Without it (or with a mismatch) all public site visitors share one API rate-limit bucket, so one visitor can exhaust the limit for everyone. |

### Public binding secret

The public site Worker forwards each visitor's address (from `CF-Connecting-IP`) to the API in `X-Foiled-Client-Ip`, so the API's limit on `/v0/public/*` (120 reads a minute) applies per visitor rather than to the Worker as a whole. The API hostname is reachable from the internet, so anyone can send that header too. The API Worker therefore honours it only when the request also carries `X-Foiled-Binding-Secret` equal to its `PUBLIC_BINDING_SECRET` (compared in constant time). Every request first has both headers stripped, before routing, so no route ever sees a value a caller made up. Any other request, including a direct one with a spoofed address, is limited by its connecting address. If the API Worker has no secret, or one shorter than 32 characters, it never trusts the header (fail closed).

We use a shared secret because Cloudflare does not mark Service Binding requests in a documented, dependable way. Such requests arrive today without `CF-Connecting-IP` or a full `cf` object, but that is not a contract, and the same shape can come from local development or a misrouted request. The secret is sent only over the `API` Service Binding, so it never crosses the internet.

Before upgrading either Worker to a version that uses this check, provision the same value on both Workers. Generate at least 32 random printable ASCII characters without whitespace (for example, a hex-encoded random value) in your secret manager and pass it directly to `wrangler secret put PUBLIC_BINDING_SECRET` through standard input for `foiled-api`. Use the same value with `wrangler secret put PUBLIC_BINDING_SECRET --name foiled-public` for `foiled-public`. Do not include a trailing newline or other whitespace: the HTTP header and the stored secret must match exactly. Keep the value out of terminal output and shell history. The public Worker warns once per isolate if its secret is missing or invalid; the API warns once per isolate when it rejects a supplied forwarding secret. Neither logs the value.

To rotate it, put the new value on `foiled-public` and then on `foiled-api`. During the mismatch, visitors share one bucket and one visitor can exhaust it for everyone; plan for that window and verify the new value on both Workers afterwards. If operators browse the public pages through the console, they can also set the same secret on `foiled-web` (`wrangler secret put PUBLIC_BINDING_SECRET --name foiled-web`); otherwise console reads of public pages share one API bucket.

Postgres credentials are not a Worker secret: they live in the Hyperdrive configuration, set when you create it.

## Entry points and auth

The control plane is never publicly reachable without auth. Two controls below are not built yet: Access JWT validation in the API Worker, and an ingest hostname that serves only ingest and job routes. Until they are, the edge (Access, the mTLS WAF rule) and the Worker's bearer-token and certificate checks are the boundary.

| Entry point | Who uses it | Auth |
| --- | --- | --- |
| Console hostname on `foiled-web` | Operators in a browser | **Cloudflare Access** application with your identity provider and MFA. `foiled-web` validates the `Cf-Access-Jwt-Assertion` JWT (signature, issuer, audience and time) on every request, so a missing or misconfigured Access policy fails closed. |
| Service Binding `API` | `foiled-web` only | Not reachable from the internet. `foiled-web` sends the operator's scoped bearer token from the session; the API Worker checks that token and its scopes. It does not see or validate the Access JWT. |
| API hostname on `foiled-api` | MCP server (#24), scripts | Cloudflare Access (service tokens for automation) in front, plus scoped bearer tokens checked in the Worker (#21). The Worker does not validate the Access JWT yet: Access at the edge is the only Access layer, so keep the application and its policy in place. |
| Ingest hostname on `foiled-api` | Sandbox hosts (#41), edge sensors (#31) | **mTLS required.** Two separate layers (#31): a WAF custom rule blocks any request without a verified, unrevoked client certificate, then the Worker checks `tlsClientAuth` on the request's `cf` object and maps the certificate fingerprint to a host or sensor identity in D1. The Worker does not yet restrict routes by hostname: every route answers here, and a request with a valid operator bearer token is authorised by that token. Keep human tokens off machines that hold sensor certificates. |
| `*.workers.dev` and preview URLs | Nobody | **Turned off** for every Foiled Worker (`"workers_dev": false`, `"preview_urls": false`). A `workers.dev` URL bypasses the Access application and the mTLS WAF rule on your zone. |

WAF custom rule for the ingest hostname (Security, WAF, custom rules), action **Block**:

```text
(http.host eq "ingest.example.com" and (not cf.tls_client_auth.cert_verified or cf.tls_client_auth.cert_revoked))
```

The in-Worker check repeats the verification (`certVerified` must be `SUCCESS`, `certRevoked` must be `0`), looks up `certFingerprintSHA256` in the D1 registry, and stamps the identity from the certificate onto every accepted event. Identity is never taken from the request body (threat model C20).

## Deploy (manual, operator only)

Run from your own machine, never from CI. Use an API token scoped to the one account and only the permissions the step needs (Workers Scripts, D1, R2, Queues, Hyperdrive). Put the account ID in your environment, not in a file in the repo.

```sh
export CLOUDFLARE_ACCOUNT_ID=...      # your account; never committed
export CLOUDFLARE_API_TOKEN=...       # scoped deploy token; never committed
```

1. **Create resources** (once):
   ```sh
   wrangler d1 create foiled-config
   wrangler r2 bucket create foiled-evidence
   wrangler queues create foiled-ingest
   wrangler queues create foiled-ingest-dlq
   wrangler queues create foiled-enrich
   wrangler queues create foiled-enrich-dlq
   read -rs PG_URL   # paste the Postgres connection string; not echoed or saved to history
   wrangler hyperdrive create foiled-pg --connection-string="$PG_URL"
   unset PG_URL
   ```
   Create the AI Gateway in the dashboard and note its ID. The Analytics Engine dataset is created on first write. Do not enable a public `r2.dev` URL or a custom domain on the evidence bucket.
2. **Fill in a private copy of the API config.** Copy `crates/api/wrangler.jsonc` (sketched in ADR 0009) to `crates/api/wrangler.private.jsonc` next to it, fill in the resource IDs and add your routes or custom domains there. Keep it out of git with a local exclude (`echo 'wrangler.private.jsonc' >> .git/info/exclude`) or a private fork. The `web/` Workers use `web/cloudflare.config.ts` instead of a Wrangler config. It has no resource IDs, so it needs no private copy; attach the custom domains in the dashboard. The API config must set `"workers_dev": false` and `"preview_urls": false`, and the web config `workersDev: false` and `previewUrls: false`.
3. **Set secrets** with `wrangler secret put` for each secret in the table above. The `web/` Workers have no Wrangler config, so name the Worker: `--name foiled-web` or `--name foiled-public`. `PUBLIC_BINDING_SECRET` goes on both `foiled-api` and `foiled-public` with the same value ([Public binding secret](#public-binding-secret)).
4. **Protect before you publish.** Create the Access applications for the console and API hostnames. Turn on mTLS for the ingest hostname and add the WAF rule. Do this before any hostname is attached to a Worker.
5. **Deploy the API Worker, then the console Worker** (the Service Binding needs its target):
   ```sh
   (cd crates/api && wrangler deploy --config wrangler.private.jsonc)
   (cd web && pnpm build && pnpm exec cf deploy --prebuilt)
   ```
   The public site is the same build in another mode: `(cd web && pnpm build --mode public && pnpm exec cf deploy --prebuilt)`. The build writes the Worker's name and bindings into `web/.cloudflare/output/`, and `--prebuilt` deploys whatever was built last, so always build straight before deploying. Add `--dry-run` first to see which Worker and bindings it would deploy. A mode other than `production`, `development` or `public` fails the build.

   **Upgrading from the Wrangler config:** `cloudflare.config.ts` declares the `SessionRevocations` Durable Object class under `exports` instead of `migrations`. The existing namespace and its data stay in place. It is one way: once a Worker has been deployed with `exports`, it cannot go back to `migrations`, and it cannot be rolled back to a version from before the change.
6. **Check** that the console hostname redirects to Access, the API hostname rejects a request without an Access token, the ingest hostname returns 403 without a client certificate, and the `workers.dev` URLs do not resolve. Check the public site from two independent client addresses: exhausting the limit from one address must not prevent the other from loading a public page. Use uncached requests in a staging environment for this check. Wherever `/v0/public/exploited` is reachable directly (for example `wrangler dev` in `crates/api`), 121 requests within the same fixed minute, each with a different `X-Foiled-Client-Ip`, must end in a 429. If the loop crosses a minute boundary, retry in the next minute:
   ```sh
   for i in $(seq 1 121); do
     curl -s -o /dev/null -w '%{http_code}\n' -H "X-Foiled-Client-Ip: 192.0.2.$((i % 250))" \
       http://localhost:8787/v0/public/exploited
   done | sort | uniq -c   # expect 120 x 200 and 1 x 429
   ```

## Optional: ThreatSieve

The committed `crates/api/wrangler.jsonc` does not bind ThreatSieve, so a default deploy works without it. Cloudflare rejects a deploy whose Service Binding names a Worker that does not exist, so the binding has to be opt-in. To turn ThreatSieve on:

1. Deploy ThreatSieve (`threatsieve-api-production`) in the same account first.
2. Add the binding to your private copy, `crates/api/wrangler.private.jsonc`:
   ```jsonc
   "services": [{ "binding": "THREATSIEVE", "service": "threatsieve-api-production" }],
   ```
3. Create a ThreatSieve API key with scope `intel:read` only and run `wrangler secret put THREATSIEVE_API_KEY` in `crates/api`.
4. Set `providers.threatsieve.enabled: true` in `configs/enrichment.yaml`, then redeploy the API Worker. Leave `show_restricted_to_requester` off unless your counsel has confirmed that the restricted sources' terms allow you to show their data to your tenants.

To turn it off again, remove the binding (or the secret); the consumer logs ThreatSieve as not configured and spends nothing.

The `foiled-enrich` consumer's batch size of 100 needs up to about 500 D1 queries per invocation, so it needs the Workers Paid plan (1,000 queries per invocation). On the Free plan (50), set `max_batch_size` to 8 or less in your private config.

## Related

- Deployment modes and the MVP topology: [modes.md](modes.md).
- Research sensor bring-up: [vps.md](vps.md).
- Why decoys are never behind the proxy: [cloudflare.md](cloudflare.md).
- Enrolment, certificate issue and revocation, sensor and host roles: [edge-sensor.md](edge-sensor.md) (#31).
- Token scopes: #21. Threat model controls C30 to C33 (operator credential theft): [threat model](../threat-model.md) (#2).
