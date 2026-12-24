//! Firecracker runtime (ADR 0002): the production driver, and the only one
//! allowed on a publicly exposed host.
//!
//! This process has no privileges. It writes a [`VmSpec`] and asks systemd
//! to start one of three units per decoy, which a polkit rule allows and
//! nothing else (`docs/deploy/vps.md`):
//!
//! | Unit | Runs | Stopped by |
//! | --- | --- | --- |
//! | `foiled-jailer@<id>` | `foiled-vmctl run`, then the jailer and Firecracker | stop, freeze |
//! | `foiled-capture@<id>` | `tcpdump` on the decoy's host interface | with the VM |
//! | `foiled-publish@<id>` | opens the decoy's ports on the frontend | before the VM |
//!
//! Every decision that matters for containment is made again, as root, by
//! `foiled-vmctl` from root-owned policy.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use foiled_core::agent::{DeadlineStop, DecoyParams};
use foiled_core::catalogue::Protocol;
use foiled_vmctl::jail::WRITABLE;
use foiled_vmctl::layout::{Layout, is_short_id, short_id};
use foiled_vmctl::policy::{Port, Proto, VmSpec};
use foiled_vmctl::state::VmState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::docker::exec_deadline;
use crate::runtime::{
    DeadlineLog, DecoySpec, ExecMeta, Feed, Guest, RtResult, Runtime, RuntimeError, SnapshotKind,
    now_ms,
};

/// Keep this much disk free for the event buffer when copying evidence.
const DISK_FLOOR: u64 = 1 << 30;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerConfig {
    /// Boot plus first health check. A decoy that takes longer has failed.
    #[serde(default = "default_start_timeout")]
    pub start_timeout_secs: u64,
    /// Record each decoy's packets. A decoy that cannot be recorded is not
    /// published.
    #[serde(default = "default_true")]
    pub packet_capture: bool,
}

fn default_start_timeout() -> u64 {
    120
}
fn default_true() -> bool {
    true
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        FirecrackerConfig {
            start_timeout_secs: default_start_timeout(),
            packet_capture: true,
        }
    }
}

/// True when this host can run micro-VMs. Reads sysfs, because the agent's
/// own unit hides `/dev/kvm` from it (`PrivateDevices=yes`).
pub fn kvm_present() -> bool {
    Path::new("/sys/class/misc/kvm").exists()
}

/// The parts of systemd the driver uses.
pub trait Units: Send + Sync {
    /// Returns once the unit reports it has started.
    fn start(&self, unit: &str) -> Result<(), String>;
    /// Returns once the unit has stopped. Stopping a stopped unit succeeds.
    fn stop(&self, unit: &str) -> Result<(), String>;
    /// The id of the unit's current run, or `None` when it is not running.
    /// A new run always has a new id.
    fn invocation(&self, unit: &str) -> Result<Option<String>, String>;
}

pub struct Systemctl {
    pub timeout: Duration,
}

impl Systemctl {
    fn call(&self, args: &[&str]) -> Result<String, String> {
        let argv: Vec<String> = ["systemctl", "--no-ask-password"]
            .iter()
            .chain(args)
            .map(|s| s.to_string())
            .collect();
        exec_deadline(&argv, self.timeout)
    }
}

/// `Key=value` lines from `systemctl show`. A unit on its way up or down
/// still counts as running: its VM may be alive.
fn parse_show(out: &str) -> Result<Option<String>, String> {
    let get = |k: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
    };
    match get("ActiveState") {
        Some("inactive" | "failed") => Ok(None),
        Some(_) => match get("InvocationID") {
            Some(id) if !id.is_empty() => Ok(Some(id.to_string())),
            _ => Err("systemd reports a running unit without an invocation id".into()),
        },
        None => Err("systemd did not report the unit's state".into()),
    }
}

impl Units for Systemctl {
    fn start(&self, unit: &str) -> Result<(), String> {
        self.call(&["start", unit]).map(|_| ())
    }
    fn stop(&self, unit: &str) -> Result<(), String> {
        self.call(&["stop", unit]).map(|_| ())
    }
    fn invocation(&self, unit: &str) -> Result<Option<String>, String> {
        parse_show(&self.call(&["show", "--property=ActiveState,InvocationID", unit])?)
    }
}

fn jailer(id: &str) -> String {
    format!("foiled-jailer@{id}.service")
}
fn capture(id: &str) -> String {
    format!("foiled-capture@{id}.service")
}
fn publish(id: &str) -> String {
    format!("foiled-publish@{id}.service")
}

/// The agent's own record of a decoy, next to the spec root reads. Survives
/// agent and host restarts, as Docker's labels do for that runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    host_id: String,
    decoy_id: String,
    job_id: String,
    params: DecoyParams,
}

/// Evidence index for one retired writable drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub decoy_id: String,
    pub generation: u32,
    pub catalogue_id: String,
    pub artefact: Option<String>,
    /// Always `forensic`: never a boot source (`docs/rotation.md`, rule 5).
    pub kind: String,
    pub file: String,
    pub sha256: String,
    pub size: u64,
    pub taken_at: i64,
}

pub struct FirecrackerRuntime {
    cfg: FirecrackerConfig,
    host_id: String,
    layout: Layout,
    forensics: PathBuf,
    units: Box<dyn Units>,
    running: Mutex<Vec<String>>,
    deadlines: DeadlineLog,
    /// One lock per decoy: a slow start must not delay another's freeze.
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

fn err(what: &str, e: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::new(format!("{what}: {e}"))
}

fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Copy a drive image, leaving holes where it holds zeros, and hash it.
fn copy_sparse(from: &Path, to: &Path) -> std::io::Result<(String, u64)> {
    let mut src = fs::File::open(from)?;
    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)?;
    let (mut hash, mut size) = (Sha256::new(), 0u64);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        if buf[..n].iter().all(|b| *b == 0) {
            dst.seek(SeekFrom::Current(n as i64))?;
        } else {
            dst.write_all(&buf[..n])?;
        }
        size += n as u64;
    }
    dst.set_len(size)?;
    dst.sync_all()?;
    Ok((hex::encode(hash.finalize()), size))
}

impl FirecrackerRuntime {
    pub fn new(cfg: FirecrackerConfig, host_id: String, state_dir: &Path) -> Self {
        let units = Systemctl {
            timeout: Duration::from_secs(cfg.start_timeout_secs.max(30)),
        };
        Self::with(cfg, host_id, state_dir, Layout::default(), Box::new(units))
    }

    pub fn with(
        cfg: FirecrackerConfig,
        host_id: String,
        state_dir: &Path,
        layout: Layout,
        units: Box<dyn Units>,
    ) -> Self {
        FirecrackerRuntime {
            cfg,
            host_id,
            layout,
            forensics: state_dir.join("capture/forensics"),
            units,
            running: Mutex::default(),
            deadlines: DeadlineLog::default(),
            locks: Mutex::default(),
        }
    }

    fn lock_for(&self, id: &str) -> Arc<Mutex<()>> {
        let mut all = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        all.entry(id.to_string()).or_default().clone()
    }

    fn id<'a>(&self, decoy_id: &'a str) -> RtResult<&'a str> {
        short_id(decoy_id).ok_or_else(|| RuntimeError::new("decoy id has no usable short form"))
    }

    fn record_path(&self, id: &str) -> PathBuf {
        self.layout.decoy(id).join("job.json")
    }

    fn record(&self, id: &str) -> RtResult<Option<Record>> {
        match fs::read(self.record_path(id)) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| err("decoy record", e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(err("decoy record", e)),
        }
    }

    /// The record for `decoy_id`, refusing one that belongs to another decoy
    /// whose id starts with the same 8 characters.
    fn own_record(&self, decoy_id: &str) -> RtResult<Option<Record>> {
        match self.record(self.id(decoy_id)?)? {
            Some(r) if r.decoy_id != decoy_id => Err(RuntimeError::new(
                "another decoy on this host has the same short id",
            )),
            r => Ok(r),
        }
    }

    fn invocation(&self, id: &str) -> RtResult<Option<String>> {
        self.units
            .invocation(&jailer(id))
            .map_err(|e| err("systemd", e))
    }

    /// Prefer the reason `foiled-vmctl` left over systemd's generic one.
    fn unit_error(&self, id: &str, what: &str, e: String) -> RuntimeError {
        let reason = fs::read_to_string(self.layout.error(id)).unwrap_or_default();
        let reason = match reason.trim() {
            "" => e,
            r => r.chars().take(500).collect(),
        };
        if reason.starts_with("isolation ruleset") {
            RuntimeError::egress(reason)
        } else {
            err(what, reason)
        }
    }

    /// Unpublish first, so attackers lose the guest before it is killed.
    /// Both steps are tried even when one fails.
    fn halt(&self, id: &str) -> RtResult<()> {
        let unpublished = self.units.stop(&publish(id));
        let stopped = self.units.stop(&jailer(id));
        // Bound to the VM's unit, so this only matters if that failed.
        let _ = self.units.stop(&capture(id));
        stopped.map_err(|e| err("stop VM", e))?;
        if self.invocation(id)?.is_some() {
            return Err(RuntimeError::new("VM is still running after stop"));
        }
        // The VM's own cleanup step also unpublishes, so with the VM gone a
        // failure here has already been made good.
        if let Err(e) = unpublished {
            eprintln!("foiled-hostd: unpublish {id}: {e}");
        }
        Ok(())
    }

    fn forget_running(&self, decoy_id: &str) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|d| d != decoy_id);
    }

    /// Wait until every TCP port accepts, or fail at the first of: the VM
    /// ending, the start timeout, the decoy's own deadline.
    fn wait_healthy(&self, id: &str, run: &str, r: &Record) -> RtResult<()> {
        let vm: VmState = fs::read(self.layout.state(id))
            .map_err(|e| err("VM state", e))
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| err("VM state", e)))?;
        let mut waiting: Vec<SocketAddr> = vm
            .ports
            .iter()
            .filter(|p| p.protocol == Proto::Tcp)
            .map(|p| SocketAddr::from((vm.guest_v4, p.port)))
            .collect();
        // A UDP service cannot be probed without knowing its protocol. The
        // VM staying up is the only sign there is.
        let settle = if waiting.is_empty() { 5 } else { 0 };
        let begun = Instant::now();
        let limit = Duration::from_secs(self.cfg.start_timeout_secs);
        loop {
            if self.invocation(id)?.as_deref() != Some(run) {
                return Err(RuntimeError::new("VM ended before it was healthy"));
            }
            if now_ms() >= r.params.hard_deadline {
                return Err(RuntimeError::new("guest deadline elapsed before start"));
            }
            waiting.retain(|a| TcpStream::connect_timeout(a, Duration::from_secs(1)).is_err());
            if waiting.is_empty() && begun.elapsed().as_secs() >= settle {
                return Ok(());
            }
            if begun.elapsed() >= limit {
                return Err(RuntimeError::new(format!(
                    "not healthy after {}s: no answer on {waiting:?}",
                    limit.as_secs()
                )));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Writable drives of this decoy's stopped generations.
    fn evidence(&self, id: &str) -> Vec<PathBuf> {
        let base = self.layout.jail_base.join("evidence");
        let mine = format!("{id}-g");
        fs::read_dir(base)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|d| d.file_name().to_string_lossy().starts_with(&mine))
            .map(|d| d.path())
            .collect()
    }
}

impl Runtime for FirecrackerRuntime {
    fn preflight(&self) -> RtResult<()> {
        if kvm_present() {
            Ok(())
        } else {
            Err(RuntimeError::new("this host has no KVM"))
        }
    }

    fn create(&self, spec: &DecoySpec) -> RtResult<ExecMeta> {
        let id = self.id(&spec.decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.own_record(&spec.decoy_id)?;
        if self.invocation(id)?.is_some() {
            return Err(RuntimeError::new("this decoy already has a running VM"));
        }
        if now_ms() >= spec.params.hard_deadline {
            return Err(RuntimeError::new("guest deadline elapsed before start"));
        }
        let artefact = spec
            .params
            .artefact
            .clone()
            .ok_or_else(|| RuntimeError::new("job has no artefact"))?;

        let dir = self.layout.decoy(id);
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(err("clear decoy directory", e));
            }
            _ => {}
        }
        let vm = VmSpec {
            decoy_id: spec.decoy_id.clone(),
            generation: spec.params.generation,
            artefact: artefact.clone(),
            ports: spec
                .params
                .listen_ports
                .iter()
                .map(|p| Port {
                    port: p.port,
                    protocol: match p.protocol {
                        Protocol::Tcp => Proto::Tcp,
                        Protocol::Udp => Proto::Udp,
                    },
                })
                .collect(),
        };
        let record = Record {
            host_id: self.host_id.clone(),
            decoy_id: spec.decoy_id.clone(),
            job_id: spec.job_id.clone(),
            params: spec.params.clone(),
        };
        let json = |v: serde_json::Result<Vec<u8>>| v.map_err(|e| err("encode", e));
        fs::create_dir_all(&dir)
            .and_then(|()| fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)))
            .map_err(|e| err("decoy directory", e))?;
        write_new(&self.record_path(id), &json(serde_json::to_vec(&record))?)
            .and_then(|()| {
                write_new(
                    &self.layout.spec(id),
                    &serde_json::to_vec(&vm).unwrap_or_default(),
                )
            })
            .map_err(|e| err("decoy directory", e))?;

        self.units
            .start(&jailer(id))
            .map_err(|e| self.unit_error(id, "start VM", e))?;
        let run = self
            .invocation(id)?
            .ok_or_else(|| RuntimeError::new("VM ended as it started"))?;
        let frontend = fs::read(self.layout.state(id))
            .ok()
            .and_then(|b| serde_json::from_slice::<VmState>(&b).ok())
            .map(|s| s.frontend_v4.to_string())
            .unwrap_or_default();
        Ok(ExecMeta {
            listen_addrs: vm
                .ports
                .iter()
                .map(|p| format!("{frontend}:{}", p.port))
                .collect(),
            pid_or_cid: run,
            artefact,
        })
    }

    fn start(&self, decoy_id: &str) -> RtResult<()> {
        let id = self.id(decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        let record = self
            .own_record(decoy_id)?
            .ok_or_else(|| RuntimeError::new("no such decoy on this host"))?;
        let run = self.invocation(id)?.ok_or_else(|| {
            RuntimeError::new("no running VM; a stopped guest is never restarted")
        })?;
        if self.cfg.packet_capture
            && let Err(e) = self.units.start(&capture(id))
        {
            // Capture needs the VM, so a VM that has just died fails this
            // step first. Report the cause, not the symptom.
            return Err(if self.invocation(id)?.as_deref() == Some(run.as_str()) {
                err("packet capture", e)
            } else {
                RuntimeError::new("VM ended before it was healthy")
            });
        }
        self.wait_healthy(id, &run, &record)?;
        self.units
            .start(&publish(id))
            .map_err(|e| self.unit_error(id, "publish", e))?;
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if !running.iter().any(|d| d == decoy_id) {
            running.push(decoy_id.into());
        }
        Ok(())
    }

    fn stop(&self, decoy_id: &str) -> RtResult<()> {
        let id = self.id(decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.own_record(decoy_id)?;
        self.halt(id)?;
        self.forget_running(decoy_id);
        Ok(())
    }

    fn destroy(&self, decoy_id: &str) -> RtResult<()> {
        self.stop(decoy_id)?;
        let id = self.id(decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        for dir in self.evidence(id) {
            // The directory entry is root's; `foiled-vmctl` sweeps empty ones.
            match fs::remove_file(dir.join(WRITABLE)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(err("wipe writable drive", e));
                }
                _ => {}
            }
        }
        match fs::remove_dir_all(self.layout.decoy(id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(err("remove decoy directory", e))
            }
            _ => Ok(()),
        }
    }

    /// Keep the stopped guest's writable drive, which holds every change
    /// made to the image. Guest memory is not captured (ADR 0002).
    fn snapshot(&self, decoy_id: &str, _kind: SnapshotKind) -> RtResult<String> {
        let id = self.id(decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        let r = self
            .own_record(decoy_id)?
            .ok_or_else(|| RuntimeError::new("no such decoy on this host"))?;
        if self.invocation(id)?.is_some() {
            return Err(RuntimeError::new(
                "a snapshot needs a stopped guest: stop or mark the decoy compromised first",
            ));
        }
        let generation = r.params.generation;
        let name = format!("{id}-g{generation}");
        let to = self.forensics.join(decoy_id).join(format!("g{generation}"));
        if to.join("manifest.json").exists() {
            return Ok(name);
        }
        let from = self.layout.evidence(id, generation).join(WRITABLE);
        let used = fs::metadata(&from)
            .map_err(|e| err("writable drive", e))?
            .blocks()
            * 512;
        // A partial copy from an interrupted attempt has no manifest.
        let _ = fs::remove_dir_all(&to);
        fs::create_dir_all(&to).map_err(|e| err("snapshot", e))?;
        let free = fs4::available_space(&to).map_err(|e| err("snapshot", e))?;
        if free < used + DISK_FLOOR {
            return Err(RuntimeError::new("snapshot skipped: disk is low"));
        }
        let (sha256, size) =
            copy_sparse(&from, &to.join(WRITABLE)).map_err(|e| err("snapshot", e))?;
        let manifest = SnapshotManifest {
            decoy_id: decoy_id.into(),
            generation,
            catalogue_id: r.params.catalogue_id,
            artefact: r.params.artefact,
            kind: "forensic".into(),
            file: WRITABLE.into(),
            sha256,
            size,
            taken_at: now_ms(),
        };
        let text = serde_json::to_vec_pretty(&manifest).map_err(|e| err("snapshot", e))?;
        write_new(&to.join("manifest.json"), &text).map_err(|e| err("snapshot", e))?;
        for (path, mode) in [
            (to.join(WRITABLE), 0o440),
            (to.join("manifest.json"), 0o440),
            (to, 0o550),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|e| err("snapshot", e))?;
        }
        Ok(name)
    }

    /// Close the packet ring so far and start a new one. The console log is
    /// followed continuously and needs nothing here.
    fn capture_flush(&self, decoy_id: &str) -> RtResult<()> {
        let id = self.id(decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !self.cfg.packet_capture || self.invocation(id)?.is_none() {
            return Ok(());
        }
        self.units
            .stop(&capture(id))
            .and_then(|()| self.units.start(&capture(id)))
            .map_err(|e| err("packet capture", e))
    }

    fn guests(&self) -> RtResult<Vec<Guest>> {
        let entries = match fs::read_dir(&self.layout.decoys) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(err("decoy directory", e)),
        };
        let mut guests = Vec::new();
        for entry in entries {
            let name = entry.map_err(|e| err("decoy directory", e))?.file_name();
            let Some(id) = name.to_str().filter(|n| is_short_id(n)) else {
                continue;
            };
            // Without a record there is no deadline to hold the guest to.
            // `params: None` makes the supervisor freeze it if it runs.
            let record = self.record(id).ok().flatten();
            let run = self.invocation(id)?;
            guests.push(match record {
                Some(r) if r.host_id == self.host_id => Guest {
                    instance: run
                        .clone()
                        .unwrap_or_else(|| format!("{id}-g{}", r.params.generation)),
                    decoy_id: r.decoy_id,
                    running: run.is_some(),
                    job_id: Some(r.job_id),
                    params: Some(r.params),
                },
                _ => Guest {
                    decoy_id: id.into(),
                    instance: run.clone().unwrap_or_default(),
                    running: run.is_some(),
                    job_id: None,
                    params: None,
                },
            });
        }
        self.deadlines.observe(&guests, now_ms());
        *self.running.lock().unwrap_or_else(|e| e.into_inner()) = guests
            .iter()
            .filter(|g| g.running)
            .map(|g| g.decoy_id.clone())
            .collect();
        Ok(guests)
    }

    fn freeze(&self, guest: &Guest) -> RtResult<()> {
        let id = self.id(&guest.decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        // A later generation has another invocation id and its own deadline.
        if self.invocation(id)?.as_deref() == Some(guest.instance.as_str()) {
            self.halt(id)?;
        }
        Ok(())
    }

    fn feed(&self, guest: &Guest) -> Option<Feed> {
        let id = short_id(&guest.decoy_id)?;
        let generation = guest.params.as_ref()?.generation;
        Some(Feed::Console {
            path: self.layout.console(id, generation),
            live: self.layout.state(id),
        })
    }

    fn deadline_stops(&self) -> Vec<DeadlineStop> {
        self.deadlines.pending()
    }
    fn acknowledge_deadline_stops(&self, stops: &[DeadlineStop]) {
        self.deadlines.acknowledge(stops);
    }

    fn running_now(&self) -> RtResult<Vec<String>> {
        Ok(self
            .guests()?
            .into_iter()
            .filter(|g| g.running)
            .map(|g| g.decoy_id)
            .collect())
    }

    fn running(&self) -> Vec<String> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use foiled_core::catalogue::{DecoyKind, ListenPort};
    use foiled_vmctl::state::slot_host;
    use std::net::TcpListener;

    const DECOY: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
    const TWIN: &str = "0a1b2c3dffffffffffffffffffffffff";

    /// systemd as far as the driver can tell. Starting a jailer writes the
    /// state file `foiled-vmctl` would; stopping one leaves the drive.
    struct FakeUnits {
        layout: Layout,
        active: Mutex<HashMap<String, String>>,
        log: Arc<Mutex<Vec<String>>>,
        fail: Arc<Mutex<Option<String>>>,
        guest: std::net::Ipv4Addr,
        runs: Mutex<u32>,
    }

    impl FakeUnits {
        fn refused(&self, call: &str) -> Result<(), String> {
            self.log.lock().unwrap().push(call.into());
            match &*self.fail.lock().unwrap() {
                Some(f) if call.contains(f.as_str()) => Err("Job failed".into()),
                _ => Ok(()),
            }
        }
    }

    fn unit_id(unit: &str) -> &str {
        unit.split(['@', '.']).nth(1).unwrap()
    }

    impl Units for FakeUnits {
        fn start(&self, unit: &str) -> Result<(), String> {
            self.refused(&format!("start {unit}"))?;
            let mut runs = self.runs.lock().unwrap();
            *runs += 1;
            self.active
                .lock()
                .unwrap()
                .insert(unit.into(), format!("run-{runs}"));
            if unit.starts_with("foiled-jailer@") {
                let id = unit_id(unit);
                let spec: VmSpec =
                    serde_json::from_slice(&fs::read(self.layout.spec(id)).unwrap()).unwrap();
                let vm = VmState {
                    decoy_id: spec.decoy_id,
                    generation: spec.generation,
                    artefact: spec.artefact,
                    rootfs_sha256: "b".repeat(64),
                    slot: 0,
                    uid: 200_000,
                    guest_v4: self.guest,
                    gateway_v4: slot_host(0, 1),
                    frontend_v4: "203.0.113.20".parse().unwrap(),
                    ports: spec.ports,
                };
                fs::write(self.layout.state(id), serde_json::to_vec(&vm).unwrap()).unwrap();
            }
            Ok(())
        }
        fn stop(&self, unit: &str) -> Result<(), String> {
            self.refused(&format!("stop {unit}"))?;
            let was = self.active.lock().unwrap().remove(unit);
            if was.is_some() && unit.starts_with("foiled-jailer@") {
                let id = unit_id(unit);
                let vm: VmState =
                    serde_json::from_slice(&fs::read(self.layout.state(id)).unwrap()).unwrap();
                let dir = self.layout.evidence(id, vm.generation);
                fs::create_dir_all(&dir).unwrap();
                let mut drive = vec![0u8; 200_000];
                drive[150_000] = 7;
                fs::write(dir.join(WRITABLE), drive).unwrap();
                fs::remove_file(self.layout.state(id)).unwrap();
            }
            Ok(())
        }
        fn invocation(&self, unit: &str) -> Result<Option<String>, String> {
            Ok(self.active.lock().unwrap().get(unit).cloned())
        }
    }

    struct Host {
        dir: tempfile::TempDir,
        rt: FirecrackerRuntime,
        layout: Layout,
        log: Arc<Mutex<Vec<String>>>,
        fail: Arc<Mutex<Option<String>>>,
        app: TcpListener,
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        fs::create_dir_all(&layout.run).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let fail = Arc::new(Mutex::new(None));
        let units = FakeUnits {
            layout: layout.clone(),
            active: Mutex::default(),
            log: log.clone(),
            fail: fail.clone(),
            guest: std::net::Ipv4Addr::LOCALHOST,
            runs: Mutex::new(0),
        };
        let cfg = FirecrackerConfig {
            start_timeout_secs: 1,
            packet_capture: true,
        };
        let rt = FirecrackerRuntime::with(
            cfg,
            "host-1".into(),
            dir.path(),
            layout.clone(),
            Box::new(units),
        );
        Host {
            rt,
            layout,
            log,
            fail,
            app: TcpListener::bind("127.0.0.1:0").unwrap(),
            dir,
        }
    }

    impl Host {
        fn spec(&self, decoy: &str, generation: u32) -> DecoySpec {
            DecoySpec {
                job_id: format!("job-{generation}"),
                decoy_id: decoy.into(),
                params: DecoyParams {
                    catalogue_id: "foiled/demo-app/1.0.0".into(),
                    decoy_kind: DecoyKind::Sandbox,
                    generation,
                    artefact: Some(format!("sha256:{}", "a".repeat(64))),
                    image: None,
                    listen_ports: vec![ListenPort {
                        port: self.app.local_addr().unwrap().port(),
                        protocol: Protocol::Tcp,
                        service: "http".into(),
                        tls: None,
                    }],
                    hard_deadline: now_ms() + 60_000,
                },
            }
        }
        fn up(&self, generation: u32) -> ExecMeta {
            let m = self.rt.create(&self.spec(DECOY, generation)).unwrap();
            self.rt.start(DECOY).unwrap();
            m
        }
        fn calls(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
        fn fail_on(&self, what: &str) {
            *self.fail.lock().unwrap() = Some(what.into());
        }
    }

    #[test]
    fn a_decoy_is_recorded_before_it_is_published() {
        let h = host();
        let meta = h.up(1);
        assert!(meta.listen_addrs[0].starts_with("203.0.113.20:"));
        assert_eq!(
            h.calls(),
            [
                "start foiled-jailer@0a1b2c3d.service",
                "start foiled-capture@0a1b2c3d.service",
                "start foiled-publish@0a1b2c3d.service",
            ]
        );
        assert_eq!(h.rt.running(), [DECOY]);
        let g = &h.rt.guests().unwrap()[0];
        assert_eq!((g.running, g.job_id.as_deref()), (true, Some("job-1")));
        assert_eq!(g.instance, meta.pid_or_cid);
        assert_eq!(g.params.as_ref().unwrap().generation, 1);
    }

    #[test]
    fn stopping_unpublishes_first_and_can_be_repeated() {
        let h = host();
        h.up(1);
        h.calls();
        h.rt.stop(DECOY).unwrap();
        let calls = h.calls();
        assert_eq!(calls[0], "stop foiled-publish@0a1b2c3d.service");
        assert_eq!(calls[1], "stop foiled-jailer@0a1b2c3d.service");
        assert!(h.rt.running().is_empty());
        h.rt.stop(DECOY).unwrap();
        h.rt.stop(TWIN).unwrap_err();
        assert!(
            h.rt.start(DECOY)
                .unwrap_err()
                .message
                .contains("never restarted"),
            "a stopped guest stays stopped"
        );
    }

    #[test]
    fn an_unhealthy_or_unrecorded_decoy_is_never_published() {
        let h = host();
        let mut s = h.spec(DECOY, 1);
        // A port nothing listens on.
        s.params.listen_ports[0].port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        h.rt.create(&s).unwrap();
        let e = h.rt.start(DECOY).unwrap_err();
        assert!(e.message.contains("not healthy after 1s"), "{e}");
        assert!(!h.calls().iter().any(|c| c.contains("publish")));

        let h = host();
        h.rt.create(&h.spec(DECOY, 1)).unwrap();
        h.fail_on("capture");
        assert!(h.rt.start(DECOY).unwrap_err().message.contains("capture"));
        assert!(!h.calls().iter().any(|c| c.contains("publish")));
    }

    #[test]
    fn a_failed_stop_is_not_reported_as_contained() {
        let h = host();
        h.up(1);
        h.fail_on("stop foiled-jailer");
        assert!(h.rt.stop(DECOY).is_err());
        assert_eq!(h.rt.running(), [DECOY]);
        // A failed unpublish alone is fine: the VM's own cleanup repeats it.
        h.fail_on("stop foiled-publish");
        h.rt.stop(DECOY).unwrap();
    }

    #[test]
    fn root_refusals_reach_the_job_result() {
        let h = host();
        h.fail_on("start foiled-jailer");
        let path = h.layout.error("0a1b2c3d");
        fs::write(&path, "artefact has no approved image on this host").unwrap();
        let e = h.rt.create(&h.spec(DECOY, 1)).unwrap_err();
        assert!(e.message.contains("no approved image"), "{e}");
        assert_eq!(e.code, None);
        fs::write(&path, "isolation ruleset: chain forward is missing").unwrap();
        let e = h.rt.create(&h.spec(DECOY, 1)).unwrap_err();
        assert_eq!(
            e.code,
            Some(foiled_core::agent::FailureCode::EgressUnverified)
        );
    }

    #[test]
    fn a_snapshot_keeps_the_drive_and_destroy_wipes_the_rest() {
        let h = host();
        h.up(1);
        let e = h.rt.snapshot(DECOY, SnapshotKind::Forensic).unwrap_err();
        assert!(e.message.contains("stopped guest"));
        h.rt.stop(DECOY).unwrap();
        let original = h.layout.evidence("0a1b2c3d", 1).join(WRITABLE);
        let bytes = fs::read(&original).unwrap();
        for _ in 0..2 {
            let name = h.rt.snapshot(DECOY, SnapshotKind::Forensic).unwrap();
            assert_eq!(name, "0a1b2c3d-g1");
        }
        h.rt.destroy(DECOY).unwrap();
        h.rt.destroy(DECOY).unwrap();
        assert!(!original.exists());
        assert!(h.rt.guests().unwrap().is_empty());

        let kept = h
            .dir
            .path()
            .join("capture/forensics")
            .join(DECOY)
            .join("g1");
        assert_eq!(fs::read(kept.join(WRITABLE)).unwrap(), bytes);
        let m: SnapshotManifest =
            serde_json::from_slice(&fs::read(kept.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(m.sha256, hex::encode(Sha256::digest(&bytes)));
        assert_eq!((m.kind.as_str(), m.size), ("forensic", 200_000));
        let mode = fs::metadata(kept.join(WRITABLE)).unwrap().mode();
        assert_eq!(mode & 0o777, 0o440, "read-only, never executable");
        // Let the temporary directory be removed.
        fs::set_permissions(&kept, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_freeze_only_hits_the_run_it_was_set_for() {
        let h = host();
        h.up(1);
        let old = h.rt.guests().unwrap().remove(0);
        h.rt.destroy(DECOY).unwrap();
        h.up(2);
        h.rt.freeze(&old).unwrap();
        assert!(h.rt.guests().unwrap()[0].running, "successor untouched");
        let new = h.rt.guests().unwrap().remove(0);
        h.rt.freeze(&new).unwrap();
        assert!(!h.rt.guests().unwrap()[0].running);
    }

    #[test]
    fn a_stop_past_the_deadline_is_reported_once() {
        let h = host();
        h.up(1);
        h.rt.stop(DECOY).unwrap();
        h.rt.guests().unwrap();
        assert!(h.rt.deadline_stops().is_empty(), "before the deadline");
        let path = h.rt.record_path("0a1b2c3d");
        let mut r: Record = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        r.params.hard_deadline = 1;
        fs::write(&path, serde_json::to_vec(&r).unwrap()).unwrap();
        h.rt.guests().unwrap();
        let stops = h.rt.deadline_stops();
        assert_eq!((stops.len(), stops[0].generation), (1, 1));
        h.rt.acknowledge_deadline_stops(&stops);
        h.rt.guests().unwrap();
        assert!(h.rt.deadline_stops().is_empty());
    }

    #[test]
    fn a_running_guest_without_a_record_has_no_deadline_to_trust() {
        let h = host();
        h.up(1);
        fs::write(h.rt.record_path("0a1b2c3d"), "{").unwrap();
        let g = h.rt.guests().unwrap().remove(0);
        assert!(g.running && g.params.is_none(), "the supervisor freezes it");
        h.rt.freeze(&g).unwrap();
        assert!(!h.rt.guests().unwrap()[0].running);
    }

    #[test]
    fn decoys_that_share_a_short_id_are_kept_apart() {
        let h = host();
        h.up(1);
        assert!(h.rt.create(&h.spec(TWIN, 1)).is_err());
        assert!(h.rt.stop(TWIN).is_err());
        assert!(h.rt.destroy(TWIN).is_err());
        assert_eq!(h.rt.running(), [DECOY]);
        assert!(h.rt.create(&h.spec("not-hex-1234", 1)).is_err());
    }

    #[test]
    fn an_expired_decoy_never_starts() {
        let h = host();
        let mut s = h.spec(DECOY, 1);
        s.params.hard_deadline = now_ms() - 1;
        assert!(h.rt.create(&s).unwrap_err().message.contains("deadline"));
        assert!(h.calls().is_empty());
    }

    #[test]
    fn systemd_states_that_may_hide_a_live_vm_count_as_running() {
        let show = |s: &str, i: &str| parse_show(&format!("ActiveState={s}\nInvocationID={i}\n"));
        assert_eq!(show("inactive", "x"), Ok(None));
        assert_eq!(show("failed", "x"), Ok(None));
        for s in ["active", "activating", "deactivating", "reloading"] {
            assert_eq!(show(s, "abc"), Ok(Some("abc".into())), "{s}");
        }
        assert!(show("active", "").is_err());
        assert!(parse_show("").is_err());
    }
}
