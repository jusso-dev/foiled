//! Capture event storage against a real Postgres (CI service container).

use foiled_core::capture::{CaptureEvent, Source, SourceKind};
use foiled_pg::{InsertError, events_between, events_for_decoy, insert_events, ip_iocs, migrate};
use tokio_postgres::{Client, NoTls};

async fn connect() -> Client {
    let url = std::env::var("FOILED_TEST_PG_URL")
        .expect("FOILED_TEST_PG_URL must point at a disposable Postgres database");
    let (client, conn) = tokio_postgres::connect(&url, NoTls).await.expect("connect");
    tokio::spawn(conn);
    migrate(&client).await.expect("migrate");
    client
}

fn fixture(name: &str) -> CaptureEvent {
    let path = format!(
        "{}/../../testdata/capture/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn stamped(mut e: CaptureEvent, tenant: &str) -> CaptureEvent {
    e.stamp(
        Source {
            kind: SourceKind::Host,
            id: "host-1".into(),
        },
        tenant,
    );
    e
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn events_insert_once_and_read_back_in_order() {
    let c = connect().await;
    let tenant = format!("cap-{}", std::process::id());
    let hook = stamped(fixture("hook-trigger.json"), &tenant);
    let http = stamped(fixture("http-upload.json"), &tenant);
    let n = insert_events(&c, &[hook.clone(), http.clone()], 1)
        .await
        .unwrap();
    assert_eq!(n, 2);
    // At-least-once redelivery is a no-op.
    let n = insert_events(&c, std::slice::from_ref(&http), 2)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let got = events_for_decoy(&c, &tenant, &http.decoy_id, 10)
        .await
        .unwrap();
    assert_eq!(got, vec![http, hook], "time order, full envelopes");
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn one_source_cannot_pre_claim_another_sources_event_id() {
    let c = connect().await;
    let tenant = format!("cap-src-{}", std::process::id());
    let http = fixture("http-upload.json");
    let from = |kind, id: &str| {
        let mut e = http.clone();
        e.stamp(
            Source {
                kind,
                id: id.into(),
            },
            &tenant,
        );
        e
    };
    // A rogue sensor sends first with the same event_id.
    let n = insert_events(&c, &[from(SourceKind::Sensor, "sensor-rogue")], 1)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let n = insert_events(&c, &[from(SourceKind::Host, "host-1")], 2)
        .await
        .unwrap();
    assert_eq!(n, 1, "the real event is still stored");
    let n = insert_events(&c, &[from(SourceKind::Host, "host-1")], 3)
        .await
        .unwrap();
    assert_eq!(n, 0, "a replay from the same source is still a no-op");
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn unstamped_events_are_refused_and_rows_are_append_only() {
    let c = connect().await;
    let raw = fixture("emulator-redis.json");
    assert!(matches!(
        insert_events(&c, std::slice::from_ref(&raw), 1).await,
        Err(InsertError::Unstamped(_))
    ));
    let tenant = format!("cap-upd-{}", std::process::id());
    insert_events(&c, &[stamped(raw.clone(), &tenant)], 1)
        .await
        .unwrap();
    let err = c
        .execute(
            "UPDATE capture_events SET severity = 'info' WHERE tenant_id = $1",
            &[&tenant],
        )
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("append-only"));
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn ip_iocs_aggregate_per_source_and_respect_since() {
    let c = connect().await;
    let tenant = format!("ioc-{}", std::process::id());
    let events = [
        stamped(fixture("http-upload.json"), &tenant),
        stamped(fixture("hook-trigger.json"), &tenant),
        stamped(fixture("emulator-redis.json"), &tenant),
    ];
    insert_events(&c, &events, 1).await.unwrap();
    // A stored packet capture names the guest, which is not an indicator.
    // An event without data still counts.
    let mut stored = events[0].clone();
    stored.event_id = "stored-pcap".into();
    stored.src.ip = "10.85.1.2".into();
    stored.data = serde_json::from_str(r#"{"evidence_object": "pcap"}"#).unwrap();
    stored.payload_ref = Some(format!("r2://b/{tenant}/d/_/network/{}", "a".repeat(64)));
    let mut bare = events[2].clone();
    bare.event_id = "bare".into();
    bare.data.clear();
    // The marker alone is something a guest could write to hide its events.
    let mut forged = events[2].clone();
    forged.event_id = "forged".into();
    forged.payload_ref = None;
    forged.data = stored.data.clone();
    insert_events(&c, &[stored, bare, forged], 1).await.unwrap();
    let rows = ip_iocs(&c, &tenant, 0).await.unwrap();
    assert_eq!(rows.len(), 2);
    let redis = rows.iter().find(|r| r.ip == "198.51.100.23").unwrap();
    assert_eq!(redis.events, 3);
    let attacker = rows.iter().find(|r| r.ip == "203.0.113.7").unwrap();
    assert_eq!(attacker.events, 2);
    assert_eq!(attacker.hook_cves, vec!["FOILED-DEMO-0001".to_string()]);
    assert_eq!(attacker.decoy_ids, vec!["dcy-demo-1".to_string()]);
    let later = ip_iocs(&c, &tenant, events[2].ts).await.unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].ip, "198.51.100.23");
    assert!(ip_iocs(&c, "nobody", 0).await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn events_between_is_half_open_and_tenant_scoped() {
    let c = connect().await;
    let tenant = format!("win-{}", std::process::id());
    let http = stamped(fixture("http-upload.json"), &tenant);
    let hook = stamped(fixture("hook-trigger.json"), &tenant);
    insert_events(&c, &[http.clone(), hook.clone()], 1)
        .await
        .unwrap();
    let all = events_between(&c, &tenant, 0, i64::MAX, 10).await.unwrap();
    assert_eq!(all, vec![http.clone(), hook.clone()]);
    let first = events_between(&c, &tenant, 0, hook.ts, 10).await.unwrap();
    assert_eq!(first, vec![http]);
    assert!(
        events_between(&c, "other", 0, i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn events_after_continues_within_one_millisecond() {
    let c = connect().await;
    let tenant = format!("after-{}", std::process::id());
    let base = stamped(fixture("http-upload.json"), &tenant);
    let events: Vec<CaptureEvent> = (0..5)
        .map(|n| {
            let mut e = base.clone();
            e.event_id = format!("burst-{n}");
            e.ts = 1_000;
            e
        })
        .chain(std::iter::once({
            let mut e = base.clone();
            e.event_id = "later".into();
            e.ts = 2_000;
            e
        }))
        .collect();
    insert_events(&c, &events, 1).await.unwrap();
    let got = foiled_pg::events_after(
        &c,
        &tenant,
        &foiled_core::capture::EventCursor::of(&events[2]),
        3_000,
        10,
    )
    .await
    .unwrap();
    let ids: Vec<&str> = got.iter().map(|e| e.event_id.as_str()).collect();
    assert_eq!(ids, vec!["burst-3", "burst-4", "later"]);
    let capped = foiled_pg::events_after(
        &c,
        &tenant,
        &foiled_core::capture::EventCursor::of(&events[2]),
        3_000,
        1,
    )
    .await
    .unwrap();
    assert_eq!(capped[0].event_id, "burst-3");
}

#[tokio::test]
#[ignore = "needs FOILED_TEST_PG_URL; CI runs it with --include-ignored"]
async fn cursor_distinguishes_sources_sharing_an_id_and_time() {
    use foiled_core::capture::EventCursor;

    let c = connect().await;
    let tenant = format!("tied-page-{}", std::process::id());
    let mut host = stamped(fixture("http-upload.json"), &tenant);
    host.event_id = "same.id".into();
    let mut sensor = host.clone();
    sensor.source.as_mut().unwrap().kind = SourceKind::Sensor;
    let mut peer = host.clone();
    peer.source.as_mut().unwrap().id.push_str("-second");
    let mut expected = vec![sensor, host, peer];
    insert_events(&c, &expected, 1).await.unwrap();
    // Every row exposes the durable disambiguation flag even when paged separately.
    for event in &mut expected {
        event.multiple_senders = true;
    }
    expected.sort_by(CaptureEvent::cmp_capture_order);
    let first = events_between(&c, &tenant, 0, i64::MAX, 1).await.unwrap();
    assert_eq!(first.as_slice(), &expected[..1]);
    for (i, event) in expected.iter().enumerate() {
        let pos = EventCursor::of(event);
        let decoded = EventCursor::decode(&pos.encode()).unwrap();
        assert_eq!(pos, decoded);
        let next = foiled_pg::events_after(&c, &tenant, &decoded, i64::MAX, 1)
            .await
            .unwrap();
        assert_eq!(
            next.as_slice(),
            &expected[i + 1..(i + 2).min(expected.len())]
        );
    }
    assert_eq!(
        foiled_pg::event_signature(&c, &tenant, 0, i64::MAX)
            .await
            .unwrap(),
        "3:1:3"
    );
    let old = EventCursor::decode(&format!("{}.73616d652e6964", expected[0].ts)).unwrap();
    let replayed = foiled_pg::events_after(&c, &tenant, &old, i64::MAX, 3)
        .await
        .unwrap();
    assert_eq!(replayed, expected);
}
