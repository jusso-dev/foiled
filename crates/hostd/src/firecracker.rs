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

use std::collections::{HashMap, HashSet};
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
use crate::evidence::{Evidence, Object, Origin};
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
}

fn default_start_timeout() -> u64 {
    120
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        FirecrackerConfig {
            start_timeout_secs: default_start_timeout(),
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
    /// For each unit, the id of its current run, or `None` when it is not
    /// running. A new run always has a new id.
    fn invocations(&self, units: &[String]) -> Result<Vec<Option<String>>, String>;

    fn invocation(&self, unit: &str) -> Result<Option<String>, String> {
        let mut runs = self.invocations(&[unit.to_string()])?;
        runs.pop().ok_or_else(|| "systemd reported nothing".into())
    }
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

/// `Key=value` lines from `systemctl show`, one block per unit in the order
/// asked for. A unit on its way up or down still counts as running: its VM
/// may be alive.
fn parse_show(out: &str, units: &[String]) -> Result<Vec<Option<String>>, String> {
    let blocks: Vec<&str> = out.split("\n\n").filter(|b| !b.trim().is_empty()).collect();
    if blocks.len() != units.len() {
        return Err("systemd did not report every unit".into());
    }
    let one = |(block, unit): (&&str, &String)| {
        let get = |k: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
        };
        if get("Id") != Some(unit.as_str()) {
            return Err(format!("systemd did not report {unit}"));
        }
        match get("ActiveState") {
            Some("inactive" | "failed") => Ok(None),
            Some(_) => match get("InvocationID") {
                Some(id) if !id.is_empty() => Ok(Some(id.to_string())),
                _ => Err(format!("{unit} runs without an invocation id")),
            },
            None => Err(format!("systemd did not report the state of {unit}")),
        }
    };
    blocks.iter().zip(units).map(one).collect()
}

impl Units for Systemctl {
    fn start(&self, unit: &str) -> Result<(), String> {
        self.call(&["start", unit]).map(|_| ())
    }
    fn stop(&self, unit: &str) -> Result<(), String> {
        self.call(&["stop", unit]).map(|_| ())
    }
    fn invocations(&self, units: &[String]) -> Result<Vec<Option<String>>, String> {
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["show", "--property=Id,ActiveState,InvocationID"];
        args.extend(units.iter().map(String::as_str));
        parse_show(&self.call(&args)?, units)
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
    pub origin: Origin,
    /// Set once the drive is in the evidence bucket and gone from here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<String>,
}

/// Written next to a packet ring: `ring-<run>.json`. Outlives the decoy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RingInfo {
    origin: Origin,
    started_at: i64,
}

/// One file of a packet ring.
struct RingFile {
    path: PathBuf,
    /// The capture unit's invocation id, from the file name.
    run: String,
    size: u64,
    modified: i64,
    /// Already renamed out of `tcpdump`'s reach (`claim`).
    claimed: bool,
}

/// Next to a retired drive whose snapshot has not succeeded. Destroying the decoy leaves
/// that drive alone. An operator who has dealt with it deletes both files.
const ONLY_COPY: &str = "KEEP";

/// A pcap file with a header and no packets.
const EMPTY_PCAP: u64 = 24;

/// `tcpdump -C 100` moves to the next file once this one is larger.
const RING_FILE_FULL: u64 = 100_000_000;

pub struct FirecrackerRuntime {
    cfg: FirecrackerConfig,
    host_id: String,
    layout: Layout,
    /// The capture volume: packet rings and forensic drives.
    captures: PathBuf,
    units: Box<dyn Units>,
    running: Mutex<Vec<String>>,
    deadlines: DeadlineLog,
    /// One lock per decoy: a slow start must not delay another's freeze.
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Packet files nobody can be found for, so each is logged once.
    unknown: Mutex<HashSet<PathBuf>>,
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

/// Take a full ring file from a running `tcpdump` under a name it never uses.
/// `None` if `tcpdump` got to the file first and is writing to it again.
fn claim(f: RingFile) -> Option<RingFile> {
    let mut name = f.path.as_os_str().to_owned();
    name.push(format!(".{}", f.modified));
    let to = PathBuf::from(name);
    fs::rename(&f.path, &to).ok()?;
    // `tcpdump` empties a file as it opens it. A rename does not disturb the
    // writer, so putting the name back is safe.
    if fs::metadata(&to).ok()?.len() <= RING_FILE_FULL {
        let _ = fs::rename(&to, &f.path);
        return None;
    }
    Some(RingFile {
        path: to,
        claimed: true,
        ..f
    })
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
            captures: state_dir.join("capture"),
            units,
            running: Mutex::default(),
            deadlines: DeadlineLog::default(),
            locks: Mutex::default(),
            unknown: Mutex::default(),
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

    /// systemd calls capture started before `tcpdump` has opened its file, so
    /// wait for proof: the health check's own packets, on disk.
    fn wait_recording(&self, id: &str) -> RtResult<()> {
        let dir = self.captures.join(id);
        for _ in 0..50 {
            let Some(run) = self
                .units
                .invocation(&capture(id))
                .map_err(|e| err("systemd", e))?
            else {
                return Err(RuntimeError::new("packet capture ended as it started"));
            };
            // Not just `ring-<run>.`: the note about the ring is there too.
            let mine = format!("ring-{run}.pcap");
            let recording = fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|f| f.file_name().to_string_lossy().starts_with(&mine))
                .any(|f| f.metadata().is_ok_and(|m| m.len() > EMPTY_PCAP));
            if recording {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(RuntimeError::new("packet capture is not recording"))
    }

    /// Note whose packets a ring holds, for when the decoy is gone.
    fn describe_ring(&self, id: &str, run: &str, r: &Record) -> RtResult<()> {
        let info = RingInfo {
            origin: self.origin(id, r)?,
            started_at: now_ms(),
        };
        let dir = self.captures.join(id);
        // `tcpdump`'s unit makes it as well, but may not have got there yet.
        fs::create_dir_all(&dir).map_err(|e| err("packet ring", e))?;
        let path = dir.join(format!("ring-{run}.json"));
        let text = serde_json::to_vec(&info).map_err(|e| err("encode", e))?;
        match write_new(&path, &text) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(err("packet ring", e)),
            _ => Ok(()),
        }
    }

    /// The guest address is only known while the VM runs, so it is kept in
    /// the decoy's directory for the snapshot that comes after.
    fn origin(&self, id: &str, r: &Record) -> RtResult<Origin> {
        let kept = self.layout.decoy(id).join("origin.json");
        if let Ok(b) = fs::read(&kept) {
            return serde_json::from_slice(&b).map_err(|e| err("decoy origin", e));
        }
        let vm: VmState = fs::read(self.layout.state(id))
            .map_err(|e| err("VM state", e))
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| err("VM state", e)))?;
        let origin = Origin {
            decoy_id: r.decoy_id.clone(),
            generation: r.params.generation,
            catalogue_id: r.params.catalogue_id.clone(),
            decoy_kind: r.params.decoy_kind,
            guest_ip: vm.guest_v4.to_string(),
        };
        let text = serde_json::to_vec(&origin).map_err(|e| err("encode", e))?;
        write_new(&kept, &text).map_err(|e| err("decoy origin", e))?;
        Ok(origin)
    }

    /// Every ring file on the capture volume that nothing writes to any
    /// more, oldest first, and the short ids they are filed under.
    ///
    /// `tcpdump` reuses its 20 names. So a finished file of a run that is
    /// still going is renamed before anyone hashes, uploads or deletes it:
    /// what is returned here can never turn into a file being written.
    fn finished_rings(&self) -> RtResult<Vec<(String, RingFile)>> {
        let mut out = Vec::new();
        let dirs = fs::read_dir(&self.captures).into_iter().flatten().flatten();
        let ids: Vec<String> = dirs
            .filter_map(|d| d.file_name().into_string().ok())
            .filter(|n| is_short_id(n))
            .collect();
        let units: Vec<String> = ids.iter().map(|id| capture(id)).collect();
        // Asked before listing: a run that starts in between is not in
        // `active`, so its files are recognised by age below.
        let active = self
            .units
            .invocations(&units)
            .map_err(|e| err("systemd", e))?;
        for (id, active) in ids.into_iter().zip(active) {
            let mut files: Vec<RingFile> = fs::read_dir(self.captures.join(&id))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|f| {
                    let name = f.file_name().into_string().ok()?;
                    let (run, rest) = name.strip_prefix("ring-")?.split_once(".pcap")?;
                    let m = f.metadata().ok()?;
                    Some(RingFile {
                        path: f.path(),
                        run: run.to_string(),
                        size: m.len(),
                        modified: m.mtime() * 1000 + m.mtime_nsec() / 1_000_000,
                        claimed: rest.contains('.'),
                    })
                })
                .collect();
            files.sort_by(|a, b| (a.modified, &a.path).cmp(&(b.modified, &b.path)));
            let is_live = |f: &RingFile| !f.claimed && active.as_ref() == Some(&f.run);
            let newest = files.iter().rposition(&is_live);
            let old = now_ms() - 5_000;
            for (i, f) in files.into_iter().enumerate() {
                let f = if is_live(&f) {
                    // Newest is not enough by itself: a clock set back makes
                    // the open file look old. A file `tcpdump` has left is
                    // always over the limit.
                    if Some(i) == newest || f.size <= RING_FILE_FULL {
                        continue;
                    }
                    match claim(f) {
                        Some(f) => f,
                        None => continue,
                    }
                } else if f.claimed || f.modified < old {
                    f
                } else {
                    continue;
                };
                out.push((id.clone(), f));
            }
        }
        out.sort_by_key(|(_, f)| f.modified);
        Ok(out)
    }

    /// Whose packets a ring holds. systemd may have restarted the capture
    /// under a new name since, so fall back to the last one described before
    /// this file was written.
    fn ring_origin(&self, id: &str, file: &RingFile) -> Option<Origin> {
        let read =
            |p: &Path| -> Option<RingInfo> { serde_json::from_slice(&fs::read(p).ok()?).ok() };
        let dir = self.captures.join(id);
        if let Some(info) = read(&dir.join(format!("ring-{}.json", file.run))) {
            return Some(info.origin);
        }
        fs::read_dir(dir)
            .ok()?
            .flatten()
            .filter(|f| f.file_name().to_string_lossy().ends_with(".json"))
            .filter_map(|f| read(&f.path()))
            .filter(|i| i.started_at <= file.modified)
            .max_by_key(|i| i.started_at)
            .map(|i| i.origin)
    }

    /// Drop the notes of rings that are gone, and directories left empty.
    fn tidy_captures(&self, id: &str) {
        let dir = self.captures.join(id);
        let names: Vec<String> = fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|f| f.file_name().into_string().ok())
            .collect();
        // Any ring still here may need any note (`ring_origin`).
        if names.iter().all(|n| n.ends_with(".json"))
            && matches!(self.units.invocation(&capture(id)), Ok(None))
        {
            for n in names {
                let _ = fs::remove_file(dir.join(n));
            }
            let _ = fs::remove_dir(dir);
        }
    }

    /// Snapshots whose drive is still on this host.
    fn saved_drives(&self) -> Vec<(PathBuf, SnapshotManifest)> {
        let list = |p: PathBuf| fs::read_dir(p).into_iter().flatten().flatten();
        list(self.captures.join("forensics"))
            .flat_map(|decoy| list(decoy.path()))
            .filter_map(|g| {
                let text = fs::read(g.path().join("manifest.json")).ok()?;
                let m: SnapshotManifest = serde_json::from_slice(&text).ok()?;
                (m.payload_ref.is_none()).then(|| (g.path(), m))
            })
            .collect()
    }

    /// A published decoy whose recording has ended for good is only a
    /// liability. Stop it; the control plane sees it gone and rotates it.
    fn stop_unrecorded(&self, id: &str) -> RtResult<()> {
        let lock = self.lock_for(id);
        // Held during a start, stop or flush, when capture is off on purpose.
        let Ok(_held) = lock.try_lock() else {
            return Ok(());
        };
        let runs = self
            .units
            .invocations(&[publish(id), capture(id)])
            .map_err(|e| err("systemd", e))?;
        if let [Some(_), None] = runs[..] {
            eprintln!("foiled-hostd: stopping {id}: packet capture has ended");
            self.halt(id)?;
        }
        Ok(())
    }

    /// Copy a stopped guest's drive to the capture volume, read-only, with a
    /// manifest. Does nothing when that has already been done.
    fn save_drive(&self, r: &Record, from: &Path) -> RtResult<()> {
        let generation = r.params.generation;
        let to = self
            .captures
            .join("forensics")
            .join(&r.decoy_id)
            .join(format!("g{generation}"));
        if to.join("manifest.json").exists() {
            return Ok(());
        }
        let used = fs::metadata(from)
            .map_err(|e| err("writable drive", e))?
            .blocks()
            * 512;
        // A partial copy from an interrupted attempt has no manifest.
        let _ = fs::remove_dir_all(&to);
        fs::create_dir_all(&to).map_err(|e| err("snapshot", e))?;
        let free = fs4::available_space(&to).map_err(|e| err("snapshot", e))?;
        if free < used + DISK_FLOOR {
            return Err(RuntimeError::new("disk is low"));
        }
        let (sha256, size) =
            copy_sparse(from, &to.join(WRITABLE)).map_err(|e| err("snapshot", e))?;
        let manifest = SnapshotManifest {
            decoy_id: r.decoy_id.clone(),
            generation,
            catalogue_id: r.params.catalogue_id.clone(),
            artefact: r.params.artefact.clone(),
            kind: "forensic".into(),
            file: WRITABLE.into(),
            sha256,
            size,
            taken_at: now_ms(),
            origin: self.origin(self.id(&r.decoy_id)?, r)?,
            payload_ref: None,
        };
        let text = serde_json::to_vec_pretty(&manifest).map_err(|e| err("snapshot", e))?;
        let read_only = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|e| err("snapshot", e))
        };
        // The manifest appears last and whole: it is what says the copy is
        // complete.
        let tmp = to.join("manifest.tmp");
        write_new(&tmp, &text).map_err(|e| err("snapshot", e))?;
        read_only(&to.join(WRITABLE), 0o440)?;
        read_only(&tmp, 0o440)?;
        fs::rename(&tmp, to.join("manifest.json")).map_err(|e| err("snapshot", e))?;
        read_only(&to, 0o550)
    }

    /// Writable drives of this decoy's stopped generations.
    fn retired_drives(&self, id: &str) -> Vec<PathBuf> {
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
        if let Err(e) = self.units.start(&capture(id)) {
            // Capture needs the VM, so a VM that has just died fails this
            // step first. Report the cause, not the symptom.
            return Err(if self.invocation(id)?.as_deref() == Some(run.as_str()) {
                err("packet capture", e)
            } else {
                RuntimeError::new("VM ended before it was healthy")
            });
        }
        // Before the health check: a guest that fails it leaves packets too.
        match self.units.invocation(&capture(id)) {
            Ok(Some(ring)) => self.describe_ring(id, &ring, &record)?,
            Ok(None) => return Err(RuntimeError::new("packet capture ended as it started")),
            Err(e) => return Err(err("systemd", e)),
        }
        self.wait_healthy(id, &run, &record)?;
        self.wait_recording(id)?;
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
        for dir in self.retired_drives(id) {
            let drive = dir.join(WRITABLE);
            if dir.join(ONLY_COPY).exists() {
                eprintln!(
                    "foiled-hostd: {} is the only copy and stays",
                    drive.display()
                );
                continue;
            }
            // The directory entry is root's; `foiled-vmctl` sweeps empty ones.
            match fs::remove_file(drive) {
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
    /// made to the image. Guest memory is not captured (ADR 0012).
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
        let from = self.layout.evidence(id, r.params.generation).join(WRITABLE);
        // Marked before the copy starts, so that an agent that dies half way
        // leaves a drive nobody wipes.
        let keep = from.with_file_name(ONLY_COPY);
        if from.exists() {
            fs::write(&keep, "no forensic copy of this drive has been made\n")
                .map_err(|e| err("mark drive", e))?;
        }
        match self.save_drive(&r, &from) {
            Ok(()) => {
                let _ = fs::remove_file(&keep);
                Ok(format!("{id}-g{}", r.params.generation))
            }
            Err(e) if from.exists() => Err(RuntimeError::new(format!(
                "{e}; the drive stays at {}",
                from.display()
            ))),
            Err(e) => Err(e),
        }
    }

    /// Close the packet ring so far and start a new one. The console log is
    /// followed continuously and needs nothing here.
    fn capture_flush(&self, decoy_id: &str) -> RtResult<()> {
        let id = self.id(decoy_id)?;
        let lock = self.lock_for(id);
        let _held = lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.invocation(id)?.is_none() {
            return Ok(());
        }
        let record = self
            .own_record(decoy_id)?
            .ok_or_else(|| RuntimeError::new("no such decoy on this host"))?;
        self.units
            .stop(&capture(id))
            .and_then(|()| self.units.start(&capture(id)))
            .map_err(|e| err("packet capture", e))?;
        match self.units.invocation(&capture(id)) {
            Ok(Some(run)) => self.describe_ring(id, &run, &record),
            Ok(None) => Err(RuntimeError::new("packet capture ended as it started")),
            Err(e) => Err(err("systemd", e)),
        }
    }

    fn guests(&self) -> RtResult<Vec<Guest>> {
        let entries = match fs::read_dir(&self.layout.decoys) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(err("decoy directory", e)),
        };
        let mut ids = Vec::new();
        for entry in entries {
            let name = entry.map_err(|e| err("decoy directory", e))?.file_name();
            ids.extend(name.to_str().filter(|n| is_short_id(n)).map(String::from));
        }
        // A rotation can replace a guest between these reads. Only a record
        // that is the same before and after belongs to the run in between;
        // otherwise one generation's deadline would be held against the next.
        let before: Vec<_> = ids
            .iter()
            .map(|id| self.record(id).ok().flatten())
            .collect();
        let units: Vec<String> = ids
            .iter()
            .flat_map(|id| [jailer(id), publish(id), capture(id)])
            .collect();
        let runs = self
            .units
            .invocations(&units)
            .map_err(|e| err("systemd", e))?;
        let mut guests = Vec::new();
        for ((id, record), runs) in ids.iter().zip(before).zip(runs.chunks(3)) {
            let [run, published, recorded] = runs else {
                continue;
            };
            if self.record(id).ok().flatten() != record {
                continue;
            }
            if published.is_some() && recorded.is_none() {
                self.stop_unrecorded(id)?;
            }
            guests.push(match record {
                Some(r) if r.host_id == self.host_id => Guest {
                    instance: run
                        .clone()
                        .unwrap_or_else(|| format!("{id}-g{}", r.params.generation)),
                    decoy_id: r.decoy_id,
                    running: run.is_some(),
                    ready: published.is_some(),
                    job_id: Some(r.job_id),
                    params: Some(r.params),
                },
                // Without a record there is no deadline to hold the guest to.
                // `params: None` makes the supervisor freeze it if it runs.
                _ => Guest {
                    decoy_id: id.clone(),
                    instance: run.clone().unwrap_or_default(),
                    running: run.is_some(),
                    ready: false,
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

    fn evidence(&self) -> RtResult<Vec<Evidence>> {
        let mut out = Vec::new();
        for (id, file) in self.finished_rings()? {
            if file.size <= EMPTY_PCAP {
                let _ = fs::remove_file(&file.path);
                self.tidy_captures(&id);
                continue;
            }
            match self.ring_origin(&id, &file) {
                Some(origin) => out.push(Evidence {
                    object: Object::Pcap,
                    origin,
                    taken_at: file.modified,
                    path: file.path,
                }),
                // Kept until it is the oldest: an operator can still read it.
                None => {
                    let mut told = self.unknown.lock().unwrap_or_else(|e| e.into_inner());
                    if told.insert(file.path.clone()) {
                        eprintln!(
                            "foiled-hostd: {} belongs to no known decoy, so it is not uploaded",
                            file.path.display()
                        );
                    }
                }
            }
        }
        out.extend(self.saved_drives().into_iter().map(|(dir, m)| Evidence {
            path: dir.join(&m.file),
            object: Object::Drive,
            origin: m.origin,
            taken_at: m.taken_at,
        }));
        Ok(out)
    }

    fn evidence_shipped(&self, item: &Evidence, payload_ref: &str) -> RtResult<()> {
        if item.object == Object::Pcap {
            fs::remove_file(&item.path).map_err(|e| err("shipped capture", e))?;
            if let Some(id) = short_id(&item.origin.decoy_id) {
                self.tidy_captures(id);
            }
            return Ok(());
        }
        // The manifest stays as the local record of where the drive went.
        let (dir, mut m) = self
            .saved_drives()
            .into_iter()
            .find(|(dir, m)| dir.join(&m.file) == item.path)
            .ok_or_else(|| RuntimeError::new("no such snapshot"))?;
        m.payload_ref = Some(payload_ref.to_string());
        let text = serde_json::to_vec_pretty(&m).map_err(|e| err("encode", e))?;
        let tmp = dir.join("manifest.tmp");
        let done = || -> std::io::Result<()> {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o750))?;
            let _ = fs::remove_file(&tmp);
            write_new(&tmp, &text)?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o440))?;
            fs::rename(&tmp, dir.join("manifest.json"))?;
            fs::remove_file(&item.path)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o550))
        };
        done().map_err(|e| err("shipped snapshot", e))
    }

    /// Only packet rings are pruned. Forensic drives are rare and wanted, and
    /// a snapshot already refuses to start when the disk is low.
    fn prune_evidence(&self, max_bytes: u64) -> RtResult<u64> {
        let rings = self.finished_rings()?;
        let mut total: u64 = rings.iter().map(|(_, f)| f.size).sum();
        let mut gone = 0;
        for (id, f) in rings {
            if total <= max_bytes {
                break;
            }
            fs::remove_file(&f.path).map_err(|e| err("prune", e))?;
            self.tidy_captures(&id);
            total -= f.size;
            gone += f.size;
        }
        Ok(gone)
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
        active: Arc<Mutex<HashMap<String, String>>>,
        log: Arc<Mutex<Vec<String>>>,
        fail: Arc<Mutex<Option<String>>>,
        guest: std::net::Ipv4Addr,
        runs: Mutex<u32>,
        captures: PathBuf,
        /// What a started `tcpdump` has written so far.
        recorded: Arc<Mutex<usize>>,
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
            if unit.starts_with("foiled-capture@") {
                let dir = self.captures.join(unit_id(unit));
                fs::create_dir_all(&dir).unwrap();
                let bytes = vec![0; *self.recorded.lock().unwrap()];
                fs::write(dir.join(format!("ring-run-{runs}.pcap00")), bytes).unwrap();
            }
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
                    unpublished: false,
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
        fn invocations(&self, units: &[String]) -> Result<Vec<Option<String>>, String> {
            let active = self.active.lock().unwrap();
            Ok(units.iter().map(|u| active.get(u).cloned()).collect())
        }
    }

    struct Host {
        dir: tempfile::TempDir,
        rt: FirecrackerRuntime,
        layout: Layout,
        log: Arc<Mutex<Vec<String>>>,
        fail: Arc<Mutex<Option<String>>>,
        active: Arc<Mutex<HashMap<String, String>>>,
        recorded: Arc<Mutex<usize>>,
        app: TcpListener,
    }

    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        fs::create_dir_all(&layout.run).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let fail = Arc::new(Mutex::new(None));
        let active = Arc::new(Mutex::new(HashMap::new()));
        let recorded = Arc::new(Mutex::new(500));
        let units = FakeUnits {
            layout: layout.clone(),
            active: active.clone(),
            log: log.clone(),
            fail: fail.clone(),
            guest: std::net::Ipv4Addr::LOCALHOST,
            runs: Mutex::new(0),
            captures: dir.path().join("capture"),
            recorded: recorded.clone(),
        };
        let cfg = FirecrackerConfig {
            start_timeout_secs: 1,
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
            active,
            recorded,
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
        assert!(g.ready);
        assert_eq!(g.instance, meta.pid_or_cid);
        assert_eq!(g.params.as_ref().unwrap().generation, 1);
    }

    #[test]
    fn a_booted_guest_that_was_never_published_is_not_ready() {
        // What an agent finds after it died between create and start.
        let h = host();
        h.rt.create(&h.spec(DECOY, 1)).unwrap();
        let g = h.rt.guests().unwrap().remove(0);
        assert!(g.running && !g.ready);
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
    fn a_decoy_whose_packets_are_not_recorded_is_not_published() {
        // tcpdump runs but has written only its file header.
        let h = host();
        *h.recorded.lock().unwrap() = 24;
        h.rt.create(&h.spec(DECOY, 1)).unwrap();
        let e = h.rt.start(DECOY).unwrap_err();
        assert!(e.message.contains("not recording"), "{e}");
        assert!(!h.calls().iter().any(|c| c.contains("publish")));

        // tcpdump dies later: the decoy goes with it.
        let h = host();
        h.up(1);
        h.rt.guests().unwrap();
        assert!(h.rt.guests().unwrap()[0].running);
        let unit = capture("0a1b2c3d");
        h.active.lock().unwrap().remove(&unit);
        h.rt.guests().unwrap();
        assert!(!h.rt.guests().unwrap()[0].running);
        assert!(h.active.lock().unwrap().is_empty(), "nothing left running");
    }

    #[test]
    fn a_drive_that_could_not_be_saved_survives_destroy() {
        let h = host();
        h.up(1);
        h.rt.stop(DECOY).unwrap();
        // A file where the snapshot directory should go.
        let blocked = h.dir.path().join("capture/forensics");
        fs::write(&blocked, "").unwrap();
        let e = h.rt.snapshot(DECOY, SnapshotKind::Forensic).unwrap_err();
        assert!(e.message.contains("the drive stays at"), "{e}");
        h.rt.destroy(DECOY).unwrap();
        let drive = h.layout.evidence("0a1b2c3d", 1).join(WRITABLE);
        assert!(drive.exists());
        assert!(h.rt.guests().unwrap().is_empty());
        // Nor does the next generation's destroy, by an agent that has
        // restarted and remembers nothing.
        h.up(2);
        h.rt.destroy(DECOY).unwrap();
        assert!(drive.exists());
        assert!(!h.layout.evidence("0a1b2c3d", 2).join(WRITABLE).exists());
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
        // A manifest cut short by a crash does not count as a snapshot.
        let to = h
            .dir
            .path()
            .join("capture/forensics")
            .join(DECOY)
            .join("g1");
        fs::create_dir_all(&to).unwrap();
        fs::write(to.join("manifest.tmp"), "").unwrap();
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

    /// Age every ring file, as if its run had ended a while ago.
    fn settle(h: &Host) {
        let old = std::time::SystemTime::now() - Duration::from_secs(60);
        for f in fs::read_dir(h.dir.path().join("capture/0a1b2c3d")).unwrap() {
            let f = fs::File::options().write(true).open(f.unwrap().path());
            f.unwrap().set_modified(old).unwrap();
        }
    }

    #[test]
    fn finished_packets_are_offered_with_the_right_generation() {
        let h = host();
        h.up(1);
        settle(&h);
        assert!(h.rt.evidence().unwrap().is_empty(), "still being written");

        // A flush closes the first ring of generation 1.
        h.rt.capture_flush(DECOY).unwrap();
        h.rt.destroy(DECOY).unwrap();
        h.up(2);
        settle(&h);
        let ready = h.rt.evidence().unwrap();
        assert_eq!(ready.len(), 2, "both of generation 1, none of 2");
        for e in &ready {
            assert_eq!(e.object, Object::Pcap);
            assert_eq!(
                (e.origin.decoy_id.as_str(), e.origin.generation),
                (DECOY, 1)
            );
            assert_eq!(e.origin.guest_ip, "127.0.0.1");
        }

        h.rt.evidence_shipped(&ready[0], "r2://b/t/d/_/network/x")
            .unwrap();
        assert!(!ready[0].path.exists() && ready[1].path.exists());
        h.rt.destroy(DECOY).unwrap();
        settle(&h);
        for e in h.rt.evidence().unwrap() {
            h.rt.evidence_shipped(&e, "r2://b/t/d/_/network/x").unwrap();
        }
        assert!(
            !h.dir.path().join("capture/0a1b2c3d").exists(),
            "notes go with the last ring"
        );
    }

    /// Give a ring file of the running capture a size and an age in seconds.
    fn ring_file(h: &Host, nn: &str, size: u64, age: u64) -> PathBuf {
        let run = h.active.lock().unwrap()[&capture("0a1b2c3d")].clone();
        let path = h
            .dir
            .path()
            .join(format!("capture/0a1b2c3d/ring-{run}.pcap{nn}"));
        let f = fs::File::create(&path).unwrap();
        f.set_len(size).unwrap();
        let at = std::time::SystemTime::now() - Duration::from_secs(age);
        f.set_modified(at).unwrap();
        path
    }

    #[test]
    fn a_full_ring_file_is_taken_out_of_reach_before_it_is_offered() {
        let h = host();
        h.up(1);
        let full = ring_file(&h, "00", RING_FILE_FULL + 1, 60);
        let open = ring_file(&h, "01", 500, 0);
        let ready = h.rt.evidence().unwrap();
        assert_eq!(ready.len(), 1);
        assert_ne!(ready[0].path, full);
        assert!(!full.exists() && ready[0].path.exists());

        // tcpdump wraps on to the name it used before.
        let reused = ring_file(&h, "00", 700, 0);
        let again = h.rt.evidence().unwrap();
        assert_eq!(again, ready, "the same file under the same name");
        h.rt.evidence_shipped(&ready[0], "r2://b/t/d/_/network/x")
            .unwrap();
        assert_eq!(h.rt.prune_evidence(0).unwrap(), 0);
        assert!(reused.exists() && open.exists(), "what is written to stays");
    }

    #[test]
    fn a_clock_set_back_does_not_make_the_open_file_look_finished() {
        let h = host();
        h.up(1);
        // The file being written carries an older time than one already full.
        let full = ring_file(&h, "00", RING_FILE_FULL + 1, 60);
        let open = ring_file(&h, "01", 500, 3600);
        assert!(h.rt.evidence().unwrap().is_empty());
        assert_eq!(h.rt.prune_evidence(0).unwrap(), 0);
        assert!(full.exists() && open.exists());
    }

    #[test]
    fn a_file_the_writer_reaches_first_is_given_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ring-a.pcap00");
        fs::write(&path, vec![0; 500]).unwrap();
        // Listed when it was full, emptied before the rename.
        let listed = RingFile {
            path: path.clone(),
            run: "a".into(),
            size: RING_FILE_FULL + 1,
            modified: 1,
            claimed: false,
        };
        assert!(claim(listed).is_none());
        assert!(path.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_guest_that_never_got_healthy_still_leaves_usable_evidence() {
        let h = host();
        h.up(1);
        h.rt.destroy(DECOY).unwrap();
        let mut s = h.spec(DECOY, 2);
        s.params.listen_ports[0].port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        h.rt.create(&s).unwrap();
        h.rt.start(DECOY).unwrap_err();
        h.rt.stop(DECOY).unwrap();
        settle(&h);
        let mut generations: Vec<u32> =
            h.rt.evidence()
                .unwrap()
                .iter()
                .map(|e| e.origin.generation)
                .collect();
        generations.sort_unstable();
        assert_eq!(generations, [1, 2], "not filed under its predecessor");
        h.rt.snapshot(DECOY, SnapshotKind::Forensic).unwrap();
        let g2 = h
            .dir
            .path()
            .join("capture/forensics")
            .join(DECOY)
            .join("g2");
        fs::set_permissions(&g2, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_ring_from_a_restarted_capture_is_still_attributed() {
        let h = host();
        h.up(1);
        h.rt.stop(DECOY).unwrap();
        let dir = h.dir.path().join("capture/0a1b2c3d");
        fs::write(dir.join("ring-unknown.pcap00"), vec![1; 100]).unwrap();
        fs::write(dir.join("ring-unknown.pcap01"), vec![1; 24]).unwrap();
        // Newer than the note, old enough to be finished.
        for f in fs::read_dir(&dir).unwrap() {
            let path = f.unwrap().path();
            if path.extension().is_some_and(|e| e == "json") {
                let mut i: RingInfo = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                i.started_at = 1;
                fs::write(&path, serde_json::to_vec(&i).unwrap()).unwrap();
            }
        }
        settle(&h);
        let ready = h.rt.evidence().unwrap();
        let odd = ready
            .iter()
            .find(|e| e.path.ends_with("ring-unknown.pcap00"));
        assert_eq!(odd.unwrap().origin.generation, 1);
        assert!(
            !dir.join("ring-unknown.pcap01").exists(),
            "empty file dropped"
        );
    }

    #[test]
    fn old_packets_are_pruned_but_never_the_open_ring_or_a_drive() {
        let h = host();
        h.up(1);
        h.rt.capture_flush(DECOY).unwrap();
        settle(&h);
        assert_eq!(h.rt.prune_evidence(500).unwrap(), 0);
        assert_eq!(h.rt.prune_evidence(499).unwrap(), 500);
        assert_eq!(h.rt.prune_evidence(0).unwrap(), 0, "the open ring stays");

        h.rt.stop(DECOY).unwrap();
        h.rt.snapshot(DECOY, SnapshotKind::Forensic).unwrap();
        settle(&h);
        h.rt.prune_evidence(0).unwrap();
        let left = h.rt.evidence().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].object, Object::Drive);

        // Once shipped, the manifest says where it went and the drive is gone.
        h.rt.evidence_shipped(&left[0], "r2://b/t/d/_/filesystem/x")
            .unwrap();
        assert!(h.rt.evidence().unwrap().is_empty());
        let dir = left[0].path.parent().unwrap();
        let m: SnapshotManifest =
            serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(m.payload_ref.as_deref(), Some("r2://b/t/d/_/filesystem/x"));
        assert!(!left[0].path.exists());
        // Snapshotting again does not bring the drive back.
        h.rt.snapshot(DECOY, SnapshotKind::Forensic).unwrap();
        assert!(h.rt.evidence().unwrap().is_empty());
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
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
        let units = |n: usize| (0..n).map(|i| format!("u{i}")).collect::<Vec<_>>();
        let block = |i: usize, s: &str, run: &str| {
            format!("Id=u{i}\nActiveState={s}\nInvocationID={run}\n")
        };
        let one = |s: &str, run: &str| parse_show(&block(0, s, run), &units(1));
        assert_eq!(one("inactive", "x"), Ok(vec![None]));
        assert_eq!(one("failed", "x"), Ok(vec![None]));
        for s in ["active", "activating", "deactivating", "reloading"] {
            assert_eq!(one(s, "abc"), Ok(vec![Some("abc".into())]), "{s}");
        }
        assert!(one("active", "").is_err());
        assert!(parse_show("", &units(1)).is_err());

        let two = format!("{}\n{}", block(0, "active", "a"), block(1, "failed", "b"));
        assert_eq!(
            parse_show(&two, &units(2)),
            Ok(vec![Some("a".into()), None])
        );
        assert!(parse_show(&two, &units(3)).is_err(), "one is missing");
        let swapped = format!("{}\n{}", block(1, "failed", "b"), block(0, "active", "a"));
        assert!(parse_show(&swapped, &units(2)).is_err(), "never mixed up");
    }
}
