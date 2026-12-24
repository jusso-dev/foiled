//! Ship packet captures straight to R2 (ADR 0005, ADR 0008).
//!
//! Only packet captures. The drive of a compromised guest is far more
//! intrusive, and belongs in a separate bucket with its own retention and an
//! audited read scope (`docs/rotation.md#forensic-snapshots`). That does not
//! exist yet, so drives stay on this host.
//!
//! The control plane mints an upload URL for one object, named by its
//! SHA-256. The bytes never pass through a Worker, and this host never holds
//! an R2 credential. Once the object is stored, a small capture envelope with
//! its `payload_ref` goes through the event buffer like any other, and the
//! local copy is deleted.
//!
//! Every step can be repeated: the object key and the event id both come from
//! the content, so a crash half way costs an upload, not a duplicate.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use foiled_core::capture::{CaptureEvent, Channel, EVIDENCE_OBJECT, Endpoint, Severity};
use foiled_core::catalogue::DecoyKind;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::buffer::SharedBuffer;
use crate::client::{ClientError, ControlPlane, StoredObject, UploadRequest};
use crate::runtime::Runtime;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    /// Send packet captures to the control plane's evidence bucket. Off keeps
    /// them on this host until the cap below.
    #[serde(default = "default_upload")]
    pub upload: bool,
    /// Most disk that captures waiting for upload may use. Over it, the
    /// oldest finished captures are deleted first.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
}

fn default_upload() -> bool {
    true
}
fn default_max_bytes() -> u64 {
    20 << 30
}
fn default_interval() -> u64 {
    60
}

impl Default for EvidenceConfig {
    fn default() -> Self {
        EvidenceConfig {
            upload: default_upload(),
            max_bytes: default_max_bytes(),
            interval_secs: default_interval(),
        }
    }
}

/// Which decoy a packet capture belongs to. Written by the runtime when
/// recording starts, because the decoy may be gone by the time it is shipped.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Origin {
    pub decoy_id: String,
    pub generation: u32,
    pub catalogue_id: String,
    pub decoy_kind: DecoyKind,
    /// The guest's own address: the envelope needs a source, and the attacker
    /// is not known without reading the capture.
    pub guest_ip: String,
}

/// One finished packet capture file, ready to ship. Nothing writes to it any more, and its
/// path is never used for anything else.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Evidence {
    pub path: PathBuf,
    pub origin: Origin,
    /// Unix ms of the last write: when the evidence was recorded.
    pub taken_at: i64,
}

fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(path)?;
    let (mut h, mut size) = (Sha256::new(), 0u64);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok((hex::encode(h.finalize()), size));
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
}

fn envelope(e: &Evidence, sha256: &str, size: u64, stored: &StoredObject) -> CaptureEvent {
    let mut data = Map::new();
    data.insert(EVIDENCE_OBJECT.into(), Value::from("pcap"));
    data.insert("size".into(), Value::from(size));
    let id = Sha256::digest(
        format!("{}\n{}\n{sha256}", e.origin.decoy_id, e.origin.generation).as_bytes(),
    );
    CaptureEvent {
        multiple_senders: false,
        event_id: hex::encode(&id[..16]),
        ts: e.taken_at.min(stored.latest_ts),
        decoy_id: e.origin.decoy_id.clone(),
        catalogue_id: e.origin.catalogue_id.clone(),
        decoy_kind: e.origin.decoy_kind,
        generation: Some(e.origin.generation),
        channel: Channel::Network,
        severity: Severity::Info,
        src: Endpoint {
            ip: e.origin.guest_ip.clone(),
            port: None,
        },
        dst: None,
        payload_ref: Some(stored.payload_ref.clone()),
        attempt_id: None,
        source: None,
        tenant_id: None,
        hook: None,
        data,
    }
}

/// Ships what the runtime has finished recording.
pub struct Shipper {
    pub runtime: Arc<dyn Runtime>,
    pub buffer: SharedBuffer,
    /// Refused for good. Tried again after an agent restart.
    refused: HashSet<PathBuf>,
    /// Hashes of files still waiting. They no longer change, and an outage
    /// must not mean reading gigabytes again every minute.
    hashed: HashMap<PathBuf, (String, u64)>,
    /// In the bucket, with the envelope still to be buffered (`false`) or
    /// only the local copy still to be deleted (`true`). What has worked is
    /// not done again.
    stored: HashMap<PathBuf, (StoredObject, bool)>,
    /// The file being hashed or sent right now. Pruning goes on meanwhile and
    /// must pass over it.
    current: InUse,
}

/// The one file the shipper is working on.
#[derive(Clone, Default)]
pub struct InUse(Arc<Mutex<Option<PathBuf>>>);

impl InUse {
    fn set(&self, path: Option<PathBuf>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = path;
    }

    /// Delete `path` unless the shipper is working on it, and say whether it
    /// went. One step under one lock: the shipper names a file before it looks
    /// at it, so it either finds the file gone or keeps it to the end.
    pub fn remove_if_free(&self, path: &Path) -> std::io::Result<bool> {
        let current = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if current.as_deref() == Some(path) {
            return Ok(false);
        }
        std::fs::remove_file(path).map(|()| true)
    }
}

impl Shipper {
    pub fn new(runtime: Arc<dyn Runtime>, buffer: SharedBuffer) -> Self {
        Shipper {
            runtime,
            buffer,
            refused: HashSet::new(),
            hashed: HashMap::new(),
            stored: HashMap::new(),
            current: InUse::default(),
        }
    }

    pub fn in_use(&self) -> InUse {
        self.current.clone()
    }

    /// Ship everything that is ready. Stops at the first sign that the
    /// control plane or the bucket is unavailable and keeps the rest.
    pub async fn ship(&mut self, cp: &ControlPlane) -> Result<usize, ClientError> {
        let result = self.ship_ready(cp).await;
        self.current.set(None);
        result
    }

    async fn ship_ready(&mut self, cp: &ControlPlane) -> Result<usize, ClientError> {
        let local = |e: String| ClientError::Unavailable(e);
        let rt = self.runtime.clone();
        let ready = tokio::task::spawn_blocking(move || rt.evidence())
            .await
            .map_err(|e| local(e.to_string()))?
            .map_err(|e| local(e.to_string()))?;
        self.refused.retain(|p| p.exists());
        self.hashed.retain(|p, _| p.exists());
        self.stored.retain(|p, _| p.exists());
        let mut sent = 0;
        for item in ready {
            if self.refused.contains(&item.path) {
                continue;
            }
            self.current.set(Some(item.path.clone()));
            // Pruned since the list was made.
            if !item.path.exists() {
                continue;
            }
            let (sha256, size) = match self.hashed.get(&item.path) {
                Some(known) => known.clone(),
                None => {
                    let path = item.path.clone();
                    let read = tokio::task::spawn_blocking(move || hash_file(&path))
                        .await
                        .map_err(|e| local(e.to_string()))?;
                    match read {
                        Ok(h) => {
                            self.hashed.insert(item.path.clone(), h.clone());
                            h
                        }
                        // One bad file must not hold up the others.
                        Err(e) => {
                            eprintln!("foiled-hostd: evidence {}: {e}", item.path.display());
                            continue;
                        }
                    }
                }
            };
            let (stored, reported) = match self.stored.get(&item.path) {
                Some(known) => known.clone(),
                None => {
                    let request = UploadRequest {
                        decoy_id: item.origin.decoy_id.clone(),
                        channel: Channel::Network,
                        sha256: sha256.clone(),
                        size,
                    };
                    match cp.upload(&request, &item.path).await {
                        Ok(stored) => (stored, false),
                        Err(e @ ClientError::Refused(..)) if !e.is_identity_problem() => {
                            eprintln!(
                                "foiled-hostd: evidence {} refused, kept on this host: {e}",
                                item.path.display()
                            );
                            self.refused.insert(item.path.clone());
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            self.stored
                .insert(item.path.clone(), (stored.clone(), reported));
            if !reported {
                // Durable in the event buffer before the local copy goes.
                self.buffer
                    .push(&envelope(&item, &sha256, size, &stored))
                    .map_err(|e| local(e.to_string()))?;
                self.stored
                    .insert(item.path.clone(), (stored.clone(), true));
            }
            let (rt, done) = (self.runtime.clone(), item.clone());
            let deleted = tokio::task::spawn_blocking(move || rt.evidence_shipped(&done))
                .await
                .map_err(|e| local(e.to_string()))?;
            if let Err(e) = deleted {
                eprintln!(
                    "foiled-hostd: evidence {} is stored but not deleted here: {e}",
                    item.path.display()
                );
                continue;
            }
            sent += 1;
        }
        Ok(sent)
    }
}

/// Ship until the agent stops. On its own task, because one upload can take
/// minutes and must not hold up jobs, heartbeats or [`prune`].
pub async fn run(
    mut shipper: Shipper,
    cfg: EvidenceConfig,
    cp: tokio::sync::watch::Receiver<ControlPlane>,
) {
    if !cfg.upload {
        return;
    }
    let mut tick = every(&cfg);
    let (mut failures, mut skip) = (0u32, 0u32);
    loop {
        tick.tick().await;
        if skip > 0 {
            skip -= 1;
            continue;
        }
        // Always the current certificate: it is renewed while we run.
        let current = cp.borrow().clone();
        match shipper.ship(&current).await {
            Ok(_) => failures = 0,
            Err(e) => {
                // Each try can send a whole file. Back off to one in 64
                // rounds, about an hour at the default interval.
                skip = (1 << failures.min(6)) - 1;
                failures += 1;
                eprintln!(
                    "foiled-hostd: evidence stays on this host, next try in {} rounds: {e}",
                    skip + 1
                );
            }
        }
    }
}

/// Hold packet captures to the cap until the agent stops, however long an
/// upload takes.
pub async fn prune(runtime: Arc<dyn Runtime>, cfg: EvidenceConfig, in_use: InUse) {
    let mut tick = every(&cfg);
    loop {
        tick.tick().await;
        let (rt, max, busy) = (runtime.clone(), cfg.max_bytes, in_use.clone());
        let gone = tokio::task::spawn_blocking(move || {
            rt.prune_evidence(max, &|p| busy.remove_if_free(p))
        })
        .await;
        match gone {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => eprintln!(
                "foiled-hostd: over evidence.max_bytes: deleted {n} bytes of packet capture that was never uploaded"
            ),
            Ok(Err(e)) => eprintln!("foiled-hostd: prune evidence: {e}"),
            Err(e) => eprintln!("foiled-hostd: prune evidence: {e}"),
        }
    }
}

fn every(cfg: &EvidenceConfig) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.interval_secs.max(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pruning_never_takes_a_file_the_shipper_has_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ring-a.pcap00");
        let in_use = InUse::default();
        std::fs::write(&path, "packets").unwrap();
        in_use.set(Some(path.clone()));
        assert!(!in_use.remove_if_free(&path).unwrap());
        in_use.set(None);
        assert!(in_use.remove_if_free(&path).unwrap() && !path.exists());

        // Both at once: whatever the shipper finds after naming a file must
        // still be there when it reads it.
        let (pruner, target) = (in_use.clone(), path.clone());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done = stop.clone();
        let pruning = std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                if pruner.remove_if_free(&target).unwrap_or(false) {
                    std::fs::write(&target, "packets").unwrap();
                }
            }
        });
        std::fs::write(&path, "packets").unwrap();
        for _ in 0..2000 {
            in_use.set(Some(path.clone()));
            if path.exists() {
                std::thread::yield_now();
                std::fs::File::open(&path).expect("claimed, so still there");
            }
            in_use.set(None);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        pruning.join().unwrap();
    }
}
