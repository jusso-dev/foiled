//! ```text
//! foiled-hostd [run] <hostd.toml>                         run the agent
//! foiled-hostd enrol <hostd.toml> <token-file>            redeem an enrolment token (#31)
//! foiled-hostd verify-update <hostd.toml> <manifest.json> <artefact>
//!                                                         verify and stage a signed build
//! ```

use foiled_hostd::runtime::now_ms;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use foiled_core::agent::TrustedKeys;
use foiled_core::capture::CaptureEvent;
use foiled_hostd::agent::Agent;
use foiled_hostd::buffer::OfflineBuffer;
use foiled_hostd::buffer::SharedBuffer;
use foiled_hostd::client::ControlPlane;
use foiled_hostd::config::{HostConfig, SandboxRuntime};
use foiled_hostd::enrol::IdentityFiles;
use foiled_hostd::evidence::Shipper;
use foiled_hostd::firecracker::kvm_present;
use foiled_hostd::follow::follow;
use foiled_hostd::gate::{JobGate, ReplayStore};
use foiled_hostd::runtime::{Feed, Guest, Runtime};
use foiled_hostd::update;
use std::sync::Arc;
use tokio::sync::mpsc;

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("foiled-hostd: {msg}");
    std::process::exit(1)
}

fn load_config(path: &str) -> HostConfig {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(format!("{path}: {e}")));
    HostConfig::parse(&text).unwrap_or_else(|e| fail(e))
}

fn identity_files(cfg: &HostConfig) -> Option<IdentityFiles> {
    match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert), Some(key)) => Some(IdentityFiles::new(
            cert.clone(),
            key.clone(),
            &cfg.state_dir,
        )),
        _ => None,
    }
}

fn control_plane(cfg: &HostConfig) -> ControlPlane {
    let identity = identity_files(cfg).map(|files| {
        let mut pem = std::fs::read(&files.cert).unwrap_or_else(|e| fail(e));
        pem.extend(std::fs::read(&files.key).unwrap_or_else(|e| fail(e)));
        reqwest::Identity::from_pem(&pem).unwrap_or_else(|e| fail(e))
    });
    // `None` only for a loopback lab mock (validated in config).
    ControlPlane::new(&cfg.api_base, &cfg.host_id, identity)
        .unwrap_or_else(|e| fail(e))
        .with_role(cfg.role)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| -> &str {
        args.get(i)
            .map(String::as_str)
            .unwrap_or_else(|| fail("missing argument; see the usage in the docs"))
    };
    match args.first().map(String::as_str) {
        Some("enrol") => {
            let cfg = load_config(arg(1));
            let files = identity_files(&cfg)
                .unwrap_or_else(|| fail("client_cert and client_key must be set to enrol"));
            std::fs::create_dir_all(&cfg.state_dir).unwrap_or_else(|e| fail(e));
            let meta = foiled_hostd::enrol::enrol(
                &cfg.api_base,
                std::path::Path::new(arg(2)),
                &files,
                &cfg.host_id,
                cfg.role,
            )
            .await
            .unwrap_or_else(|e| fail(e));
            println!(
                "enrolled {} {} in tenant {}; certificate {} expires at {}",
                meta.role.as_str(),
                meta.agent_id,
                meta.tenant_id,
                meta.cert_sha256,
                meta.expires_at
            );
        }
        Some("verify-update") => {
            let cfg = load_config(arg(1));
            let mut keys = TrustedKeys::default();
            for k in &cfg.release_keys {
                keys.add_hex(&k.id, &k.public_key)
                    .unwrap_or_else(|e| fail(e));
            }
            let manifest = std::fs::read_to_string(arg(2)).unwrap_or_else(|e| fail(e));
            let target = update::current_target()
                .unwrap_or_else(|| fail(update::UpdateError::UnknownTarget));
            let staged = update::stage_update(
                &keys,
                &manifest,
                std::path::Path::new(arg(3)),
                &target,
                env!("CARGO_PKG_VERSION"),
                &cfg.state_dir,
            )
            .unwrap_or_else(|e| fail(e));
            println!("verified and staged {}", staged.display());
        }
        Some("run") => run(load_config(arg(1))).await,
        Some(path) => run(load_config(path)).await,
        None => run(load_config("/etc/foiled/hostd.toml")).await,
    }
}

async fn run(cfg: HostConfig) {
    // First, before touching the state directory or the network: a host
    // configured for a runtime it cannot drive must not start and report
    // decoys that are not running (#91).
    let kvm_present = kvm_present();
    let (sandbox_runtime, runtime) =
        foiled_hostd::runtime::from_config(&cfg, kvm_present).unwrap_or_else(|e| fail(e));
    if sandbox_runtime == SandboxRuntime::Fake {
        eprintln!(
            "foiled-hostd: sandbox_runtime = \"fake\": dry run. Nothing runs and nothing is captured; \
             the control plane marks these decoys as dry runs"
        );
    }
    let mut keys = TrustedKeys::default();
    for k in &cfg.trusted_keys {
        keys.add_hex(&k.id, &k.public_key)
            .unwrap_or_else(|e| fail(e));
    }
    std::fs::create_dir_all(&cfg.state_dir).unwrap_or_else(|e| fail(e));
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(cfg.state_dir.join("hostd.lock"))
        .unwrap_or_else(|e| fail(e));
    lock.try_lock()
        .unwrap_or_else(|e| fail(format!("cannot exclusively lock host state: {e}")));
    let files = identity_files(&cfg);
    if let Some(files) = &files {
        foiled_hostd::enrol::recover(files).unwrap_or_else(|e| fail(e));
    }
    let cp = control_plane(&cfg);
    let gate = JobGate {
        host_id: cfg.host_id.clone(),
        keys,
        allowlist: cfg.allowlist.iter().cloned().collect::<HashSet<_>>(),
        replays: ReplayStore::open(cfg.state_dir.join("replays.json")).unwrap_or_else(|e| fail(e)),
    };
    let buffer = OfflineBuffer::open(cfg.state_dir.join("buffer"), cfg.buffer_cap())
        .unwrap_or_else(|e| fail(e));
    let supervised = sandbox_runtime != SandboxRuntime::Fake;
    let mut agent = Agent {
        host_id: cfg.host_id.clone(),
        gate,
        runtime,
        sandbox_runtime,
        cp,
        buffer: buffer.into(),
        publicly_exposed: cfg.publicly_exposed,
        kvm_present,
        state_dir: cfg.state_dir.clone(),
    };

    let (shutdown, stop) = tokio::sync::watch::channel(false);
    let supervisor = if supervised {
        let inventory = inspect_guests(agent.runtime.clone())
            .await
            .unwrap_or_else(|e| fail(e));
        // Restore containment before taking another lease. A failed stop
        // remains visible in the inventory and the supervisor retries it.
        let mut overdue = tokio::task::JoinSet::new();
        for g in inventory.iter().filter(|g| {
            g.running
                && g.params
                    .as_ref()
                    .is_none_or(|p| p.hard_deadline <= now_ms())
        }) {
            let rt = agent.runtime.clone();
            let g = g.clone();
            overdue.spawn_blocking(move || rt.freeze(&g));
        }
        while let Some(result) = overdue.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                eprintln!("foiled-hostd: startup deadline containment requires retry: {result:?}");
            }
        }
        let (tx, rx) = mpsc::channel(256);
        let spool = agent.buffer.clone();
        let writer_shutdown = stop.clone();
        let writer = std::thread::spawn(move || spool_logs(rx, spool, writer_shutdown));
        let runtime = agent.runtime.clone();
        Some((
            tokio::spawn(supervise(runtime, inventory, tx, stop)),
            writer,
        ))
    } else {
        None
    };
    let (current_cp, shipper_cp) = tokio::sync::watch::channel(agent.cp.clone());
    let shipper = Shipper::new(agent.runtime.clone(), agent.buffer.clone());
    let pruner = tokio::spawn(foiled_hostd::evidence::prune(
        agent.runtime.clone(),
        cfg.evidence.clone(),
        shipper.in_use(),
    ));
    let shipper = tokio::spawn(foiled_hostd::evidence::run(
        shipper,
        cfg.evidence.clone(),
        shipper_cp,
    ));
    let mut poll = tokio::time::interval(Duration::from_secs(cfg.poll_secs));
    let mut beat = tokio::time::interval(Duration::from_secs(cfg.heartbeat_secs));
    let mut renewal = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = poll.tick() => {
                if let Err(e) = agent.run_jobs(now_ms()).await { eprintln!("foiled-hostd: {e}"); }
                // The API takes 120 batches a minute from one host.
                let batches = (cfg.poll_secs as usize * 3 / 2).clamp(1, 60);
                if let Err(e) = agent.flush_batches(batches).await { eprintln!("foiled-hostd: {e}"); }
            }
            _ = beat.tick() => {
                if let Err(e) = agent.heartbeat(now_ms()).await { eprintln!("foiled-hostd: {e}"); }
            }
            _ = renewal.tick() => {
                // Renew at two thirds of the certificate's life, then reconnect
                // with the new identity. The old one works for 24 hours more.
                if let Some(files) = &files {
                    match foiled_hostd::enrol::renew_if_due(&agent.cp, files, now_ms()).await {
                        Ok(Some(meta)) => {
                            eprintln!("foiled-hostd: renewed certificate {}", meta.cert_sha256);
                            agent.cp = control_plane(&cfg);
                            let _ = current_cp.send(agent.cp.clone());
                        }
                        Ok(None) => {}
                        Err(e) => eprintln!("foiled-hostd: {e}"),
                    }
                }
            }
        }
    }
    // An upload cut short is repeated after the restart, under the same name.
    shipper.abort();
    pruner.abort();
    if let Some((task, writer)) = supervisor {
        let _ = shutdown.send(true);
        let _ = task.await;
        let _ = writer.join();
    }
}

fn spool_logs(
    mut rx: mpsc::Receiver<CaptureEvent>,
    spool: SharedBuffer,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    while let Some(first) = rx.blocking_recv() {
        let mut batch = vec![first];
        while batch.len() < 32 {
            match rx.try_recv() {
                Ok(event) => batch.push(event),
                Err(_) => break,
            }
        }
        // Keep the batch on write failure. A prefix may already be durable;
        // stable capture event IDs make a repeated write safe at ingest.
        while let Err(e) = spool.push_batch(&batch) {
            if *shutdown.borrow() {
                rx.close();
                let count = batch.len() + rx.len();
                spool.note_dropped(count as u64);
                eprintln!("foiled-hostd: shutdown with {count} unconfirmed capture writes: {e}");
                return;
            }
            eprintln!("foiled-hostd: capture write failed; retrying: {e}");
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

async fn inspect_guests(rt: Arc<dyn Runtime>) -> Result<Vec<Guest>, String> {
    tokio::task::spawn_blocking(move || rt.guests())
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

async fn freeze_at_deadline(rt: Arc<dyn Runtime>, guest: Guest) {
    let deadline = guest.params.as_ref().map_or(0, |p| p.hard_deadline);
    loop {
        let ms = deadline.saturating_sub(now_ms());
        if ms <= 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(ms.min(1000) as u64)).await;
    }
    loop {
        let rt = rt.clone();
        let target = guest.clone();
        let stopped = tokio::task::spawn_blocking(move || rt.freeze(&target)).await;
        if matches!(stopped, Ok(Ok(()))) {
            return;
        }
        eprintln!(
            "foiled-hostd: deadline containment failed for {}: {stopped:?}",
            guest.decoy_id
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Read the runtime's durable inventory independently of job polling and
/// ingest. Address followers and freezes by immutable instance so rotation
/// cannot redirect an old deadline or log reader onto the successor
/// generation.
async fn supervise(
    rt: Arc<dyn Runtime>,
    mut guests: Vec<Guest>,
    tx: mpsc::Sender<CaptureEvent>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut followers: HashMap<Feed, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut freezes: HashMap<String, tokio::task::JoinHandle<()>> = HashMap::new();
    loop {
        followers.retain(|feed, handle| match feed {
            // Ends by itself once the VM is gone and its last lines are read.
            // Remembered while the guest is listed, so it is read only once.
            Feed::Console { .. } => {
                !handle.is_finished() || guests.iter().any(|g| rt.feed(g).as_ref() == Some(feed))
            }
            Feed::Command(_) => {
                let keep = !handle.is_finished()
                    && guests
                        .iter()
                        .any(|g| g.running && rt.feed(g).as_ref() == Some(feed));
                if !keep {
                    handle.abort();
                }
                keep
            }
        });
        freezes.retain(|cid, h| {
            let keep = !h.is_finished() && guests.iter().any(|g| g.running && &g.instance == cid);
            if !keep {
                h.abort();
            }
            keep
        });
        for guest in guests.iter().filter(|g| g.running) {
            // Start a per-incarnation timer immediately. A stalled inventory
            // refresh, a control-plane outage or another guest's slow stop
            // must not delay an already known deadline.
            freezes.entry(guest.instance.clone()).or_insert_with(|| {
                let rt = rt.clone();
                let guest = guest.clone();
                tokio::spawn(freeze_at_deadline(rt, guest))
            });
        }
        for guest in &guests {
            // A stopped VM's console may still hold lines nobody has read.
            let Some(feed) = rt
                .feed(guest)
                .filter(|f| guest.running || matches!(f, Feed::Console { .. }))
            else {
                continue;
            };
            if let Some(p) = &guest.params {
                followers.entry(feed.clone()).or_insert_with(|| {
                    tokio::spawn(follow(feed, guest.decoy_id.clone(), p.clone(), tx.clone()))
                });
            }
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        match inspect_guests(rt.clone()).await {
            Ok(updated) => guests = updated,
            Err(e) => eprintln!("foiled-hostd: inventory unavailable: {e}"),
        }
    }
    for (_, handle) in followers {
        handle.abort();
        let _ = handle.await;
    }
    for (_, handle) in freezes {
        handle.abort();
        let _ = handle.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn deadline_freeze_does_not_wait_for_the_job_loop() {
        use foiled_core::agent::DecoyParams;
        use foiled_hostd::runtime::{FakeRuntime, Runtime};
        let rt = Arc::new(FakeRuntime::default());
        rt.start("d1").unwrap();
        let params = DecoyParams {
            catalogue_id: "test".into(),
            decoy_kind: foiled_core::catalogue::DecoyKind::Sandbox,
            generation: 1,
            artefact: None,
            image: None,
            listen_ports: vec![],
            hard_deadline: now_ms() + 40,
        };
        let g = Guest {
            decoy_id: "d1".into(),
            instance: "cid1".into(),
            running: true,
            ready: true,
            params: Some(params),
            job_id: Some("j1".into()),
        };
        tokio::time::timeout(Duration::from_secs(3), freeze_at_deadline(rt.clone(), g))
            .await
            .unwrap();
        assert!(rt.running().is_empty());
    }
}
