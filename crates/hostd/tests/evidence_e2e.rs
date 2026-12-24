//! Evidence upload end to end: the real API mints the URL and takes the
//! envelope, and a stand-in bucket takes the bytes.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use foiled_api::auth::{ClientCert, sha256_hex};
use foiled_api::memory::MemoryStore;
use foiled_api::routes::ingest::UploadConfig;
use foiled_api::store::{IdentityRecord, TokenRecord};
use foiled_api::{AppState, router};
use foiled_core::agent::JobSigner;
use foiled_core::auth::{Role, Scope};
use foiled_core::catalogue::DecoyKind;
use foiled_core::sigv4::Credentials;
use foiled_hostd::buffer::OfflineBuffer;
use foiled_hostd::client::{ClientError, ControlPlane};
use foiled_hostd::evidence::{Evidence, Object, Origin, Shipper};
use foiled_hostd::runtime::{
    DecoySpec, ExecMeta, FakeRuntime, RtResult, Runtime, RuntimeError, SnapshotKind,
};

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

type Stored = Arc<Mutex<Vec<(String, HeaderMap, Bytes)>>>;

#[derive(Clone, Default)]
struct Bucket {
    stored: Stored,
    down: Arc<Mutex<bool>>,
    /// Refuse a body that contains this, as R2 does for a bad checksum.
    refuses: Arc<Mutex<Option<&'static str>>>,
}

async fn store_object(
    State(b): State<Bucket>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if *b.down.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    if let Some(bad) = *b.refuses.lock().unwrap()
        && body.windows(bad.len()).any(|w| w == bad.as_bytes())
    {
        return StatusCode::BAD_REQUEST;
    }
    b.stored
        .lock()
        .unwrap()
        .push((uri.path().to_string(), headers, body));
    StatusCode::OK
}

async fn listen(app: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr.to_string()
}

/// Cloudflare's mTLS check, and an R2 endpoint that speaks plain HTTP: the
/// API only ever signs `https://` URLs.
async fn edge(req: Request, next: Next) -> Response {
    let mut req = req;
    if !req.headers().contains_key("authorization") {
        req.extensions_mut().insert(ClientCert {
            verified: true,
            sha256: "01".repeat(32),
        });
    }
    let mint = req.uri().path() == "/v0/uploads";
    let res = next.run(req).await;
    if !mint {
        return res;
    }
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    (
        status,
        [("content-type", "application/json")],
        text.replace("https://127.0.0.1", "http://127.0.0.1"),
    )
        .into_response()
}

/// Offers files the way the Firecracker runtime does.
struct Finished {
    inner: FakeRuntime,
    items: Mutex<Vec<Evidence>>,
    shipped: Mutex<Vec<String>>,
    /// Pretend the local copy cannot be deleted.
    stuck: Mutex<bool>,
}

impl Runtime for Finished {
    fn create(&self, s: &DecoySpec) -> RtResult<ExecMeta> {
        self.inner.create(s)
    }
    fn start(&self, d: &str) -> RtResult<()> {
        self.inner.start(d)
    }
    fn stop(&self, d: &str) -> RtResult<()> {
        self.inner.stop(d)
    }
    fn destroy(&self, d: &str) -> RtResult<()> {
        self.inner.destroy(d)
    }
    fn snapshot(&self, d: &str, k: SnapshotKind) -> RtResult<String> {
        self.inner.snapshot(d, k)
    }
    fn capture_flush(&self, d: &str) -> RtResult<()> {
        self.inner.capture_flush(d)
    }
    fn running(&self) -> Vec<String> {
        self.inner.running()
    }
    fn evidence(&self) -> RtResult<Vec<Evidence>> {
        Ok(self.items.lock().unwrap().clone())
    }
    fn evidence_shipped(&self, item: &Evidence, payload_ref: &str) -> RtResult<()> {
        if *self.stuck.lock().unwrap() {
            return Err(RuntimeError::new("read-only file system"));
        }
        self.items.lock().unwrap().retain(|i| i != item);
        self.shipped.lock().unwrap().push(payload_ref.into());
        Ok(())
    }
}

struct Lab {
    _dir: tempfile::TempDir,
    dir: std::path::PathBuf,
    base: String,
    bucket: Bucket,
    cp: ControlPlane,
    decoy: String,
}

async fn lab(uploads: bool) -> Lab {
    let bucket = Bucket::default();
    let host = listen(
        Router::new()
            .route("/{*key}", put(store_object))
            .with_state(bucket.clone()),
    )
    .await;
    let store = Arc::new(MemoryStore::new());
    store.add_token(TokenRecord {
        id: "admin1".into(),
        tenant_id: "t1".into(),
        role: Role::Human,
        scopes: vec![Scope::Admin],
        secret_sha256: sha256_hex(SECRET),
        expires_at: None,
        revoked: false,
        auto_approve: false,
    });
    store.add_identity(IdentityRecord {
        id: "host-1".into(),
        tenant_id: "t1".into(),
        role: Role::Host,
        scopes: vec![
            Scope::HostLease,
            Scope::HostReport,
            Scope::HostIngest,
            Scope::HostUpload,
        ],
        cert_sha256: "01".repeat(32),
        revoked: false,
        valid_until: None,
        expires_at: None,
    });
    let mut state = AppState::new(store, Arc::new(foiled_hostd::runtime::now_ms));
    state.job_signer = Some(Arc::new(JobSigner::from_seed_hex("k1", SEED).unwrap()));
    if uploads {
        state.uploads = Some(UploadConfig {
            host,
            bucket: "foiled-evidence".into(),
            credentials: Credentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "not-a-real-secret".into(),
            },
            expires_secs: 300,
        });
    }
    let base = format!(
        "http://{}",
        listen(router(state).layer(middleware::from_fn(edge))).await
    );
    let created: serde_json::Value = reqwest::Client::new()
        .post(format!("{base}/v0/decoys"))
        .bearer_auth(format!("fo_admin1.{SECRET}"))
        .json(&serde_json::json!({"catalogue_id": "emulator/redis/7.0", "allow_draft": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cp = ControlPlane::new(&base, "host-1", None).unwrap();
    // Leasing the create job places the decoy on this host.
    assert_eq!(cp.lease().await.unwrap().len(), 1);
    let dir = tempfile::tempdir().unwrap();
    Lab {
        dir: dir.path().to_path_buf(),
        _dir: dir,
        base,
        bucket,
        cp,
        decoy: created["decoy"]["id"].as_str().unwrap().into(),
    }
}

impl Lab {
    fn item(&self, decoy: &str, name: &str, bytes: &[u8]) -> Evidence {
        let path = self.dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        Evidence {
            path,
            object: Object::Pcap,
            origin: Origin {
                decoy_id: decoy.into(),
                generation: 1,
                catalogue_id: "emulator/redis/7.0".into(),
                decoy_kind: DecoyKind::Emulation,
                guest_ip: "10.85.1.2".into(),
            },
            taken_at: foiled_hostd::runtime::now_ms() - 1000,
        }
    }

    fn shipper(&self, items: Vec<Evidence>) -> (Shipper, Arc<Finished>, OfflineBuffer) {
        let rt = Arc::new(Finished {
            inner: FakeRuntime::default(),
            items: Mutex::new(items),
            shipped: Mutex::default(),
            stuck: Mutex::new(false),
        });
        let open = || OfflineBuffer::open(self.dir.join("buffer"), 1 << 30).unwrap();
        (Shipper::new(rt.clone(), open().into()), rt, open())
    }

    async fn get(&self, path: &str) -> String {
        let r = reqwest::Client::new()
            .get(format!("{}{path}", self.base))
            .bearer_auth(format!("fo_admin1.{SECRET}"))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{path}: {}", r.status());
        r.text().await.unwrap()
    }
}

#[tokio::test]
async fn a_capture_goes_to_the_bucket_and_only_a_reference_to_the_api() {
    let lab = lab(true).await;
    let bytes: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
    let (mut shipper, rt, buffer) = lab.shipper(vec![lab.item(&lab.decoy, "a.pcap", &bytes)]);
    assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 1);

    let sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(&bytes))
    };
    let key = format!("t1/{}/_/network/{sha}", lab.decoy);
    {
        let stored = lab.bucket.stored.lock().unwrap();
        let (path, headers, body) = &stored[0];
        assert_eq!(path, &format!("/foiled-evidence/{key}"));
        assert_eq!(body, &bytes);
        assert_eq!(
            headers["content-length"], "300000",
            "sent whole, not chunked"
        );
        assert!(headers.contains_key("x-amz-checksum-sha256"));
        assert!(!headers.contains_key("authorization"));
    }
    let reference = format!("r2://foiled-evidence/{key}");
    assert_eq!(
        rt.shipped.lock().unwrap().as_slice(),
        std::slice::from_ref(&reference)
    );

    // The API accepts the envelope, and nobody mistakes the guest for an
    // attacker.
    let events = buffer.peek(10).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload_ref.as_deref(), Some(reference.as_str()));
    lab.cp.send_events(&events).await.unwrap();
    assert!(!lab.get("/v0/exports/iocs.csv").await.contains("10.85.1.2"));
    assert!(!lab.get("/v0/attempts").await.contains("10.85.1.2"));

    // The same bytes again give the same object and the same event.
    let again = lab.item(&lab.decoy, "b.pcap", &bytes);
    rt.items.lock().unwrap().push(again);
    shipper.ship(&lab.cp).await.unwrap();
    let ids: Vec<String> = buffer
        .peek(10)
        .unwrap()
        .into_iter()
        .map(|e| e.event_id)
        .collect();
    assert_eq!(ids[0], ids[1]);
}

#[tokio::test]
async fn nothing_is_lost_while_the_bucket_or_uploads_are_off() {
    let off = lab(false).await;
    let (mut shipper, rt, buffer) = off.shipper(vec![off.item(&off.decoy, "a.pcap", b"packets")]);
    assert!(matches!(
        shipper.ship(&off.cp).await,
        Err(ClientError::Unavailable(_))
    ));
    assert_eq!(rt.items.lock().unwrap().len(), 1);
    assert!(buffer.peek(1).unwrap().is_empty());

    let lab = lab(true).await;
    let (mut shipper, rt, buffer) = lab.shipper(vec![lab.item(&lab.decoy, "a.pcap", b"packets")]);
    *lab.bucket.down.lock().unwrap() = true;
    let e = shipper.ship(&lab.cp).await.unwrap_err().to_string();
    assert!(e.contains("503") && !e.contains("X-Amz"), "{e}");
    assert_eq!(rt.items.lock().unwrap().len(), 1);
    assert!(buffer.peek(1).unwrap().is_empty());
    *lab.bucket.down.lock().unwrap() = false;
    assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 1);
}

#[tokio::test]
async fn a_file_that_cannot_be_deleted_is_not_sent_or_reported_twice() {
    let lab = lab(true).await;
    let a = lab.item(&lab.decoy, "a.pcap", b"first");
    let b = lab.item(&lab.decoy, "b.pcap", b"second");
    let (mut shipper, rt, buffer) = lab.shipper(vec![a, b]);
    *rt.stuck.lock().unwrap() = true;
    for _ in 0..3 {
        assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 0);
    }
    assert_eq!(
        lab.bucket.stored.lock().unwrap().len(),
        2,
        "both, once each"
    );
    assert_eq!(buffer.peek(10).unwrap().len(), 2);
    *rt.stuck.lock().unwrap() = false;
    assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 2);
    assert_eq!(lab.bucket.stored.lock().unwrap().len(), 2);
    assert_eq!(buffer.peek(10).unwrap().len(), 2);
}

#[tokio::test]
async fn a_host_clock_that_runs_ahead_does_not_cost_the_reference() {
    let lab = lab(true).await;
    let mut item = lab.item(&lab.decoy, "a.pcap", b"packets");
    item.taken_at += 3_600_000;
    let (mut shipper, _, buffer) = lab.shipper(vec![item]);
    assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 1);
    // Ingest refuses an envelope from the future.
    lab.cp.send_events(&buffer.peek(10).unwrap()).await.unwrap();
}

#[tokio::test]
async fn a_bad_file_does_not_hold_up_the_rest() {
    let lab = lab(true).await;
    *lab.bucket.refuses.lock().unwrap() = Some("mangled");
    let mangled = lab.item(&lab.decoy, "a.pcap", b"mangled");
    let gone = lab.item(&lab.decoy, "b.pcap", b"");
    std::fs::remove_file(&gone.path).unwrap();
    let good = lab.item(&lab.decoy, "c.pcap", b"packets");
    let (mut shipper, rt, _) = lab.shipper(vec![mangled.clone(), gone.clone(), good]);
    assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 1);
    assert_eq!(*rt.items.lock().unwrap(), [mangled.clone(), gone]);
    assert!(mangled.path.exists());
}

#[tokio::test]
async fn one_refused_file_does_not_hold_up_the_rest() {
    let lab = lab(true).await;
    let stranger = lab.item("0000000000000000000000000000dead", "x.pcap", b"not ours");
    let mine = lab.item(&lab.decoy, "a.pcap", b"packets");
    let (mut shipper, rt, _) = lab.shipper(vec![stranger.clone(), mine]);
    assert_eq!(shipper.ship(&lab.cp).await.unwrap(), 1);
    assert_eq!(
        rt.items.lock().unwrap().as_slice(),
        std::slice::from_ref(&stranger)
    );
    assert!(stranger.path.exists(), "kept for an operator");
    assert_eq!(
        shipper.ship(&lab.cp).await.unwrap(),
        0,
        "and not asked again"
    );
}
