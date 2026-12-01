# Exploit attempts

An **attempt** is everything one source did to one decoy in one burst of activity (#25). It is the object CVE mapping (#12), ATT&CK mapping (#26), confidence (#27), LLM correlation (#28), actor association (#29), campaigns (#33), IOCs (#34) and the radar (#35) all hang their links on. Attempts replace "sessions" from earlier drafts; the timeline view of an attempt is [attempt-timeline.md](attempt-timeline.md) (#10).

The contract is [`schemas/attempt.schema.json`](../schemas/attempt.schema.json). The grouping lives in `foiled_core::attempt` and is deterministic: the same evidence always produces the same attempts with the same ids, in any input order. Raw capture events are never changed or deleted; analyst labels, merges and splits (planned, `PATCH /v0/attempts/{id}`) are stored separately and audited.

## Fields

| Field | Meaning |
| --- | --- |
| `attempt_id` | `att_` plus 24 hex characters, a hash of tenant, decoy, source and the first event id. When a decoy has captured through multiple authenticated senders, their sender-qualified IDs supersede its ambiguous legacy IDs. Past decisions on those legacy IDs remain available for analyst review. |
| `tenant_id`, `decoy_id`, `catalogue_id`, `decoy_kind` | Where it happened. |
| `source`, `sensor_id` | Authenticated sender kind and ID. `sensor_id` also names the sender when it is an edge sensor. Older snapshots can omit `source`. |
| `src` | The attacker's address as the decoy saw it. |
| `first_seen`, `last_seen` | Unix ms. |
| `state`, `state_history` | `probe`, `exploit` or `post-exploitation`, and every move with the signal and event that caused it. |
| `event_ids`, `payload_refs` | The sending identity scopes every capture event ID. Payload references identify R2 objects. |
| `hook_hits` | Vulnerable-path hooks that fired (#32), with stage and CVE id. |
| `ioc_refs` | Ids of the IOCs extracted from the attempt, in order of first appearance ([iocs.md](iocs.md), #34). Filled by the API read model; `attempt::build` alone leaves it empty. |
| `campaign_id` | The campaign the attempt was clustered into, or null ([campaigns.md](campaigns.md), #33). Filled by the API read model: by clustering on the list, from the campaign registry on the detail route, so ids hold as the window moves ([campaigns.md](campaigns.md#api)); `attempt::build` alone leaves it null. |
| `labels` | Analyst labels. |
| `noise` | Targeted versus mass score for the source (below). |

## Grouping

1. Sort the tenant's events by time, event ID, sender kind and sender fingerprint.
2. **Attacker-facing events** (`network`, `application`, `hook` channels) are keyed by decoy, sending identity and source address. A new attempt starts when the same source has been quiet on the same decoy for more than the idle gap (default 30 minutes).
3. **Guest-side events** (`egress`, `dns`, `filesystem`, `process`, `quarantine`) come from inside the decoy, so their `src` is the guest. They join the most recently active attempt from the same decoy and sending identity within the idle gap. If there is none, they are reported as orphans rather than dropped.
4. Attempts stay per decoy. Cross-decoy and cross-sensor grouping is the campaign layer ([campaigns.md](campaigns.md), #33).

Examples, both in the [golden test](../testdata/attempts/demo-fleet.input.json):

- **Sandbox decoy.** `203.0.113.7` loads `/admin`, posts an upload with `../` in the path, the demo hook fires at `trigger` and then `post_exploit`, and the guest tries to fetch a second stage (egress, blocked). One attempt, five events, state `post-exploitation`, two hook hits.
- **Emulation decoy.** `198.51.100.23` sends `INFO` to the Redis emulator and `GET /` to the sandbox decoy a few seconds apart. Two attempts (one per decoy), both `probe`. `192.0.2.44` later sends `CONFIG SET dir /var/spool/cron`: its own `probe` attempt until the #12 signature pass marks it.

## State machine

State only moves forward: `probe` to `exploit` to `post-exploitation`.

| Signal | Source | Moves to |
| --- | --- | --- |
| First contact | Any attacker-facing event | `probe` |
| Matcher or sequence hit | #12 tier 1 and 2 | `exploit` |
| Hook at `trigger` | #32 | `exploit` |
| Hook at `post_exploit` or `cleanup` | #32 | `post-exploitation` |
| Egress or DNS from the guest | #4 boundary | `post-exploitation` |
| File write or quarantine | #9 | `post-exploitation` |
| Process exec | #9 (v0.2) | `post-exploitation` |
| YARA match | #11 | `post-exploitation` |
| Canary used | #17 | `post-exploitation` |

Matcher, YARA and canary signals are computed outside the grouping and passed in by event id, so this module never needs to know their rule formats. The API passes tier 1 signature hits ([exploit-attribution.md](exploit-attribution.md)) today.

## Noise score

Every attempt carries a score for its source, from 0 (looks targeted) to 100 (looks like mass scanning), computed over the tenant's events in the same window. It is an input to confidence (#27), never a replacement for CVE confidence, and is shown next to the source address in the console (#14). The idea follows [lessons.md](research/lessons.md): broad, shallow activity across many products is scanning; narrow, deep activity is more interesting.

| Input | Effect |
| --- | --- |
| Distinct catalogue products touched | 1: base 10. 2 to 3: base 40. 4 or more: base 70. |
| Decoys touched | 5 or more: +10 |
| Events in the window | 1,000 or more: +10 |
| ThreatSieve scanner classification `reputation.scanner.is_scanner` (#11) | +20 |
| ThreatSieve `reputation.scanner.benign_service` (#11) | at least 90 (known business or research service) |
| ThreatSieve `reputation.classification` and `tags` (#11) | evidence only, no points |

Bands: 0 to 29 `targeted`, 30 to 59 `mixed`, 60 and above `mass`. `evidence` lists every reason in words, and `fleet_scope` says what the score could see (`tenant` today, `fleet` once shared research sensors report through #31 and #35).

The ThreatSieve inputs come from `enrichment::noise_inputs` over the source address's cached Facts ([enrichment.md](enrichment.md#how-facts-are-consumed)). No scanner Fact means unknown and is neutral, the same as `is_scanner: false`. A `threatsieve_restricted` answer (any source that is not redistributable or not for commercial use, such as GreyNoise) counts only for the tenant whose lookup fetched it, and only once the operator has opted in with `show_restricted_to_requester`; its evidence lines say `restricted source, console only`. Another tenant's restricted answer never moves a score.

Examples: one source, one product, a handful of requests scores 10 (`targeted`). A source that touched five different products scores 80 (`mass`). A source ThreatSieve marks as a benign service scores at least 90, and one it classifies as a scanner gains 20.

## API

- `GET /v0/attempts`: filters `since`, `until`, `decoy_id`, `decoy_kind`, `sensor_id`, `src`, `state`, `cve`, `campaign_id`, `technique`, `min_confidence`, `limit`. Newest activity first. `technique` and `min_confidence` match on the attempt's confidence links (#27) as computed, before analyst overrides. Agents use the same filters through the MCP tool `query_attempts` ([mcp/foiled-mcp.md](mcp/foiled-mcp.md)).
- `GET /v0/attempts/{attempt_id}`.
- `GET /v0/attempts/{attempt_id}/timeline`: the ordered timeline, JSON or `format=text` ([attempt-timeline.md](attempt-timeline.md)).
- `GET /v0/attempts/{attempt_id}/iocs`: the attempt's IOCs, with `file_ioc_limited` for memory-only implants ([iocs.md](iocs.md)).

Attempts are a read model built on request from Postgres capture events over a bounded window (default 7 days, at most 31 days and 20,000 events, with `truncated` set when the cap is hit) so request handlers stay inside Workers CPU limits. A table materialised by the ingest consumer can replace this later without changing the contract or the ids.

## Related

- [attempt-timeline.md](attempt-timeline.md): timeline and pcap extract for one attempt (#10).
- #12 CVE tiers, #26 ATT&CK techniques, #27 confidence, #28 LLM, #29 actors: links per attempt.
- [iocs.md](iocs.md): IOCs extracted from attempts (#34).
- [campaigns.md](campaigns.md): attempts clustered across decoys and sensors (#33).
- #32 hooks.
