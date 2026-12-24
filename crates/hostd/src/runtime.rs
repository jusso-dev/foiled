//! The decoy runtime interface (ADR 0002). Only the host agent calls it,
//! never anything on the network. [`FirecrackerRuntime`] implements it on
//! real hosts, [`DockerRuntime`] in a local lab, and [`FakeRuntime`] records
//! calls for tests and dry runs (`sandbox_runtime = "fake"`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use foiled_core::agent::{DeadlineStop, DecoyParams, FailureCode, SandboxRuntime};

use crate::config::{ConfigError, HostConfig};
use crate::docker::DockerRuntime;
use crate::evidence::Evidence;
use crate::firecracker::FirecrackerRuntime;

/// Build the runtime `cfg` names. Never substitutes one runtime for another:
/// a host that cannot run what it is configured for is an error, and the
/// agent exits rather than report decoys that do not run (#91).
pub fn from_config(
    cfg: &HostConfig,
    kvm_present: bool,
) -> Result<(SandboxRuntime, Arc<dyn Runtime>), ConfigError> {
    let runtime: Arc<dyn Runtime> = match cfg.sandbox_runtime {
        SandboxRuntime::Docker => {
            Arc::new(DockerRuntime::new(cfg.docker.clone(), cfg.host_id.clone()))
        }
        SandboxRuntime::Fake => Arc::new(FakeRuntime::default()),
        SandboxRuntime::Firecracker if !kvm_present => return Err(ConfigError::NoKvm),
        SandboxRuntime::Firecracker => Arc::new(FirecrackerRuntime::new(
            cfg.firecracker.clone(),
            cfg.host_id.clone(),
            &cfg.state_dir,
        )),
    };
    Ok((cfg.sandbox_runtime, runtime))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoySpec {
    pub job_id: String,
    pub decoy_id: String,
    pub params: DecoyParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecMeta {
    pub listen_addrs: Vec<String>,
    pub pid_or_cid: String,
    pub artefact: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    /// Read-only evidence of a possibly compromised guest; never booted.
    Forensic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    pub message: String,
    /// Reported to the control plane as the job result's `failure_code`.
    pub code: Option<FailureCode>,
}

impl RuntimeError {
    pub fn new(message: impl Into<String>) -> Self {
        RuntimeError {
            message: message.into(),
            code: None,
        }
    }

    /// The decoy network's egress block could not be confirmed (#93).
    pub fn egress(message: impl Into<String>) -> Self {
        RuntimeError {
            message: format!("egress unverified: {}", message.into()),
            code: Some(FailureCode::EgressUnverified),
        }
    }
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub type RtResult<T> = Result<T, RuntimeError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guest {
    pub decoy_id: String,
    pub instance: String,
    pub running: bool,
    /// Started in full: healthy once, and open to attackers. A guest can run
    /// without this when the agent died part way through a start.
    pub ready: bool,
    pub params: Option<DecoyParams>,
    pub job_id: Option<String>,
}

/// Where a guest's log lines come from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Feed {
    /// The stdout of a command that follows the log.
    Command(Vec<String>),
    /// A serial console file. It is complete once `live` no longer exists.
    Console { path: PathBuf, live: PathBuf },
}

/// Guests found stopped past their deadline, and whether the control plane
/// has been told. The runtime's own inventory survives a restart; this only
/// tracks what this process has reported.
#[derive(Default)]
pub struct DeadlineLog(Mutex<BTreeMap<(String, u32), bool>>);

impl DeadlineLog {
    pub fn observe(&self, guests: &[Guest], now: i64) {
        let mut known = self.0.lock().unwrap();
        let mut seen = BTreeMap::new();
        for g in guests {
            if !g.running
                && let Some(p) = &g.params
                && p.hard_deadline <= now
            {
                let key = (g.decoy_id.clone(), p.generation);
                let sent = known.get(&key).copied().unwrap_or(false);
                seen.insert(key, sent);
            }
        }
        *known = seen;
    }

    pub fn pending(&self) -> Vec<DeadlineStop> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, sent)| !**sent)
            .take(100)
            .map(|((id, generation), _)| DeadlineStop {
                decoy_id: id.clone(),
                generation: *generation,
            })
            .collect()
    }

    pub fn acknowledge(&self, stops: &[DeadlineStop]) {
        let mut known = self.0.lock().unwrap();
        for stop in stops {
            if let Some(sent) = known.get_mut(&(stop.decoy_id.clone(), stop.generation)) {
                *sent = true;
            }
        }
    }
}

/// Blocking interface; the agent runs it on a blocking thread.
pub trait Runtime: Send + Sync {
    /// Read-only checks that a later `create` would also run (for Docker,
    /// the egress preflight). Rotate and reset call it before tearing down
    /// the running decoy, so a check that is bound to fail never leaves the
    /// decoy absent, unless the reason indicates compromise: that decoy is
    /// contained anyway. `create` must still check for itself.
    fn preflight(&self) -> RtResult<()> {
        Ok(())
    }
    fn create(&self, spec: &DecoySpec) -> RtResult<ExecMeta>;
    fn start(&self, decoy_id: &str) -> RtResult<()>;
    /// Freeze networking and stop the guest. Never asks the guest to shut down.
    fn stop(&self, decoy_id: &str) -> RtResult<()>;
    fn destroy(&self, decoy_id: &str) -> RtResult<()>;
    fn snapshot(&self, decoy_id: &str, kind: SnapshotKind) -> RtResult<String>;
    /// Push buffered capture for this decoy to the host buffer.
    fn capture_flush(&self, decoy_id: &str) -> RtResult<()>;
    fn running(&self) -> Vec<String>;
    fn running_now(&self) -> RtResult<Vec<String>> {
        Ok(self.running())
    }
    fn deadline_stops(&self) -> Vec<DeadlineStop> {
        Vec::new()
    }
    fn acknowledge_deadline_stops(&self, _stops: &[DeadlineStop]) {}

    /// Inventory from the runtime, including stopped containers, for recovery.
    fn guests(&self) -> RtResult<Vec<Guest>> {
        Ok(Vec::new())
    }
    /// Finished packet captures that can be shipped, oldest first.
    fn evidence(&self) -> RtResult<Vec<Evidence>> {
        Ok(Vec::new())
    }
    /// `item` is stored in the evidence bucket: delete the local copy.
    fn evidence_shipped(&self, _item: &Evidence) -> RtResult<()> {
        Ok(())
    }
    /// Delete the oldest finished recordings until what is left fits in
    /// `max_bytes`. `remove` deletes one, or returns false if it is in use.
    /// Returns how many bytes went.
    fn prune_evidence(
        &self,
        _max_bytes: u64,
        _remove: &dyn Fn(&Path) -> std::io::Result<bool>,
    ) -> RtResult<u64> {
        Ok(0)
    }

    /// The guest's log, when this runtime has one to follow.
    fn feed(&self, _guest: &Guest) -> Option<Feed> {
        None
    }
    /// Stop exactly the observed incarnation (a Docker CID or a systemd
    /// invocation, never a reused name).
    fn freeze(&self, guest: &Guest) -> RtResult<()> {
        self.stop(&guest.decoy_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Create {
        decoy_id: String,
        artefact: String,
        generation: u32,
    },
    Start(String),
    Stop(String),
    Destroy(String),
    Snapshot(String),
    CaptureFlush(String),
}

/// Predicate selecting calls a [`FakeRuntime`] should fail.
pub type FailWhen = fn(&Call) -> bool;

/// Records every call. Can be told to fail a given call.
#[derive(Default)]
pub struct FakeRuntime {
    pub calls: Mutex<Vec<Call>>,
    running: Mutex<Vec<String>>,
    fail_on: Mutex<Option<FailWhen>>,
}

impl FakeRuntime {
    pub fn failing_when(f: FailWhen) -> Self {
        let r = FakeRuntime::default();
        *r.fail_on.lock().unwrap() = Some(f);
        r
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn record(&self, c: Call) -> RtResult<()> {
        let fail = self.fail_on.lock().unwrap().is_some_and(|f| f(&c));
        self.calls.lock().unwrap().push(c);
        if fail {
            Err(RuntimeError::new("injected failure"))
        } else {
            Ok(())
        }
    }
}

impl Runtime for FakeRuntime {
    fn create(&self, spec: &DecoySpec) -> RtResult<ExecMeta> {
        let artefact = spec.params.artefact.clone().unwrap_or_default();
        self.record(Call::Create {
            decoy_id: spec.decoy_id.clone(),
            artefact: artefact.clone(),
            generation: spec.params.generation,
        })?;
        Ok(ExecMeta {
            listen_addrs: spec
                .params
                .listen_ports
                .iter()
                .map(|p| format!("10.85.1.2:{}", p.port))
                .collect(),
            pid_or_cid: format!("fake-{}", spec.decoy_id),
            artefact,
        })
    }

    fn start(&self, decoy_id: &str) -> RtResult<()> {
        self.record(Call::Start(decoy_id.into()))?;
        self.running.lock().unwrap().push(decoy_id.into());
        Ok(())
    }

    fn stop(&self, decoy_id: &str) -> RtResult<()> {
        self.record(Call::Stop(decoy_id.into()))?;
        self.running.lock().unwrap().retain(|d| d != decoy_id);
        Ok(())
    }

    fn destroy(&self, decoy_id: &str) -> RtResult<()> {
        self.record(Call::Destroy(decoy_id.into()))
    }

    fn snapshot(&self, decoy_id: &str, _kind: SnapshotKind) -> RtResult<String> {
        self.record(Call::Snapshot(decoy_id.into()))?;
        Ok(format!("snap-{decoy_id}"))
    }

    fn capture_flush(&self, decoy_id: &str) -> RtResult<()> {
        self.record(Call::CaptureFlush(decoy_id.into()))
    }

    fn running(&self) -> Vec<String> {
        self.running.lock().unwrap().clone()
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB: &str = r#"
host_id = "lab-1"
api_base = "http://127.0.0.1:8787"
publicly_exposed = false
allowlist = []
state_dir = "/tmp/foiled-test"

[[trusted_keys]]
id = "k1"
public_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
"#;

    fn build(runtime: &str, kvm: bool) -> Result<SandboxRuntime, ConfigError> {
        let cfg = HostConfig::parse(&format!("sandbox_runtime = \"{runtime}\"\n{LAB}"))?;
        from_config(&cfg, kvm).map(|(kind, _)| kind)
    }

    #[test]
    fn startup_builds_only_the_runtime_that_was_named() {
        for kvm in [true, false] {
            assert_eq!(build("docker", kvm), Ok(SandboxRuntime::Docker));
            assert_eq!(build("fake", kvm), Ok(SandboxRuntime::Fake));
        }
        assert_eq!(build("firecracker", true), Ok(SandboxRuntime::Firecracker));
        // Without KVM the agent stops. It never quietly runs something else,
        // whether Firecracker was named or is only the default.
        assert_eq!(build("firecracker", false), Err(ConfigError::NoKvm));
        let cfg = HostConfig::parse(LAB).unwrap();
        assert!(matches!(from_config(&cfg, false), Err(ConfigError::NoKvm)));
    }
}
