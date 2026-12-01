//! Every job passes this gate before the runtime sees it.
//!
//! Refused: anything not signed by a trusted key, jobs for another host,
//! expired jobs, jobs issued implausibly far in the future, replays of an
//! idempotency key already run, destructive jobs without a reason, and
//! create or rebuild jobs whose artefact is not on the local allow-list.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::PathBuf;

use foiled_core::agent::{JobBody, JobKind, JobResult, SignedJob, TrustedKeys, VerifyError};

/// How far ahead of the host clock a job's `issued_at` may be.
pub const MAX_ISSUE_SKEW_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    Signature(VerifyError),
    WrongHost { expected: String, got: String },
    Expired,
    FromTheFuture,
    Replay,
    Journal(String),
    MissingReason,
    MissingArtefact,
    NotAllowListed(String),
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rejection::Signature(e) => write!(f, "signature: {e}"),
            Rejection::WrongHost { expected, got } => {
                write!(f, "job is for host {got}, this is {expected}")
            }
            Rejection::Expired => write!(f, "job has expired"),
            Rejection::FromTheFuture => write!(f, "job issued too far in the future"),
            Rejection::Journal(e) => write!(f, "job journal: {e}"),
            Rejection::Replay => write!(f, "idempotency key already used"),
            Rejection::MissingReason => write!(f, "destructive job without a reason"),
            Rejection::MissingArtefact => write!(f, "no pinned artefact in the job"),
            Rejection::NotAllowListed(a) => {
                write!(f, "artefact {a} is not on the local allow-list")
            }
        }
    }
}

/// A numeric expiry is also the format written by earlier versions. Those
/// entries prove admission only and must never be treated as a failed job.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum Entry {
    Tombstone(i64),
    Acknowledged {
        expires_at: i64,
        result: JobResult,
    },

    Pending {
        job: Box<JobBody>,
        result: Option<JobResult>,
    },
}

pub struct ReplayStore {
    path: Option<PathBuf>,
    seen: HashMap<String, Entry>,
}

impl ReplayStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            seen: HashMap::new(),
        }
    }

    pub fn open(path: PathBuf) -> io::Result<Self> {
        let seen = match std::fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(path),
            seen,
        })
    }

    fn contains(&self, key: &str) -> bool {
        self.seen.contains_key(key)
    }

    fn update(&mut self, key: &str, entry: Entry, now: i64) -> io::Result<()> {
        let mut next = self.seen.clone();
        next.retain(|_, e| match e {
            Entry::Tombstone(exp)
            | Entry::Acknowledged {
                expires_at: exp, ..
            } => *exp > now,
            Entry::Pending { .. } => true,
        });
        next.insert(key.to_owned(), entry);
        if let Some(path) = &self.path {
            let tmp = path.with_extension("tmp");
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut f = options.open(&tmp)?;
            f.write_all(&serde_json::to_vec(&next)?)?;
            f.sync_all()?;
            std::fs::rename(tmp, path)?;
            if let Some(dir) = path.parent() {
                std::fs::File::open(dir)?.sync_all()?;
            }
        }
        self.seen = next;
        Ok(())
    }

    pub(crate) fn pending(&self) -> Vec<(JobBody, Option<JobResult>)> {
        self.seen
            .values()
            .filter_map(|entry| match entry {
                Entry::Pending { job, result } => Some((job.as_ref().clone(), result.clone())),
                Entry::Tombstone(_) | Entry::Acknowledged { .. } => None,
            })
            .collect()
    }

    pub(crate) fn record(
        &mut self,
        job: &JobBody,
        result: Option<JobResult>,
        now: i64,
    ) -> io::Result<()> {
        self.update(
            &job.idempotency_key,
            Entry::Pending {
                job: Box::new(job.clone()),
                result,
            },
            now,
        )
    }

    pub(crate) fn saved_result(&self, job: &JobBody) -> Option<JobResult> {
        let result = match self.seen.get(&job.idempotency_key)? {
            Entry::Pending {
                result: Some(r), ..
            }
            | Entry::Acknowledged { result: r, .. } => r,
            _ => return None,
        };
        (result.job_id == job.job_id).then(|| result.clone())
    }

    pub(crate) fn acknowledged(
        &mut self,
        job: &JobBody,
        result: &JobResult,
        now: i64,
    ) -> io::Result<()> {
        self.update(
            &job.idempotency_key,
            Entry::Acknowledged {
                expires_at: job.expires_at,
                result: result.clone(),
            },
            now,
        )
    }
}

pub struct JobGate {
    pub host_id: String,
    pub keys: TrustedKeys,
    pub allowlist: HashSet<String>,
    pub replays: ReplayStore,
}

impl JobGate {
    /// Check a signed job. On success the idempotency key is recorded, so the
    /// same job cannot be admitted twice.
    pub fn admit(&mut self, job: &SignedJob, now: i64) -> Result<JobBody, Rejection> {
        let body = self.keys.verify(job).map_err(Rejection::Signature)?;
        if body.host_id != self.host_id {
            return Err(Rejection::WrongHost {
                expected: self.host_id.clone(),
                got: body.host_id,
            });
        }
        if self.replays.contains(&body.idempotency_key) {
            return Err(Rejection::Replay);
        }
        if body.expires_at <= now {
            return Err(Rejection::Expired);
        }
        if body.issued_at > now + MAX_ISSUE_SKEW_MS {
            return Err(Rejection::FromTheFuture);
        }
        if body.kind.needs_reason() && body.reason.is_none() {
            return Err(Rejection::MissingReason);
        }
        if matches!(
            body.kind,
            JobKind::DecoyCreate | JobKind::DecoyRotate | JobKind::DecoyReset
        ) {
            if body.decoy.as_ref().is_some_and(|p| p.hard_deadline <= now) {
                return Err(Rejection::Expired);
            }
            let artefact = body
                .decoy
                .as_ref()
                .and_then(|d| d.artefact.clone())
                .ok_or(Rejection::MissingArtefact)?;
            if !self.allowlist.contains(&artefact) {
                return Err(Rejection::NotAllowListed(artefact));
            }
        }
        // A failed write here would let a restart replay the job; refuse rather.
        self.replays
            .record(&body, None, now)
            .map_err(|e| Rejection::Journal(e.to_string()))?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use foiled_core::agent::{DecoyParams, JobSigner};
    use foiled_core::catalogue::DecoyKind;
    use foiled_core::decoy::{Reason, ReasonCode};

    const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const NOW: i64 = 1_800_000_000_000;

    fn signer() -> JobSigner {
        JobSigner::from_seed_hex("k1", SEED).unwrap()
    }

    fn gate() -> JobGate {
        let mut keys = TrustedKeys::default();
        keys.add_hex("k1", &signer().public_key_hex()).unwrap();
        JobGate {
            host_id: "host-1".into(),
            keys,
            allowlist: HashSet::from(["emulator:redis/redis-7.0".to_string()]),
            replays: ReplayStore::in_memory(),
        }
    }

    fn create(key: &str, artefact: Option<&str>) -> JobBody {
        JobBody {
            job_id: format!("job-{key}"),
            host_id: "host-1".into(),
            tenant_id: "t1".into(),
            decoy_id: "d1".into(),
            kind: JobKind::DecoyCreate,
            reason: None,
            decoy: Some(DecoyParams {
                catalogue_id: "emulator/redis/7.0".into(),
                decoy_kind: DecoyKind::Emulation,
                generation: 1,
                artefact: artefact.map(str::to_string),
                image: None,
                listen_ports: vec![],
                hard_deadline: NOW + 86_400_000,
            }),
            idempotency_key: key.into(),
            issued_at: NOW,
            expires_at: NOW + 60_000,
        }
    }

    #[test]
    fn admits_a_good_job_once() {
        let mut g = gate();
        let job = signer().sign(&create("k1", Some("emulator:redis/redis-7.0")));
        assert!(g.admit(&job, NOW).is_ok());
        assert_eq!(g.admit(&job, NOW + 1), Err(Rejection::Replay));
    }

    #[test]
    fn forged_jobs_are_rejected() {
        let mut g = gate();
        let forger = JobSigner::from_seed_hex("k1", &"07".repeat(32)).unwrap();
        let job = forger.sign(&create("k1", Some("emulator:redis/redis-7.0")));
        assert!(matches!(g.admit(&job, NOW), Err(Rejection::Signature(_))));
        // Editing a signed body (for example swapping the artefact) breaks it.
        let mut job = signer().sign(&create("k2", Some("emulator:redis/redis-7.0")));
        job.body = job.body.replace("redis-7.0\"", "redis-6.0\"");
        assert!(matches!(g.admit(&job, NOW), Err(Rejection::Signature(_))));
    }

    #[test]
    fn expired_and_future_jobs_are_rejected() {
        let mut g = gate();
        let job = signer().sign(&create("k1", Some("emulator:redis/redis-7.0")));
        assert_eq!(g.admit(&job, NOW + 60_000), Err(Rejection::Expired));
        let mut future = create("k2", Some("emulator:redis/redis-7.0"));
        future.issued_at = NOW + MAX_ISSUE_SKEW_MS + 1;
        future.expires_at = future.issued_at + 60_000;
        assert_eq!(
            g.admit(&signer().sign(&future), NOW),
            Err(Rejection::FromTheFuture)
        );
    }

    #[test]
    fn jobs_for_other_hosts_are_rejected() {
        let mut g = gate();
        let mut other = create("k1", Some("emulator:redis/redis-7.0"));
        other.host_id = "host-2".into();
        assert!(matches!(
            g.admit(&signer().sign(&other), NOW),
            Err(Rejection::WrongHost { .. })
        ));
    }

    #[test]
    fn artefacts_must_be_pinned_and_allow_listed() {
        let mut g = gate();
        assert_eq!(
            g.admit(&signer().sign(&create("k1", None)), NOW),
            Err(Rejection::MissingArtefact)
        );
        let unlisted = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            g.admit(&signer().sign(&create("k2", Some(&unlisted))), NOW),
            Err(Rejection::NotAllowListed(unlisted))
        );
    }

    #[test]
    fn destructive_jobs_need_a_reason() {
        let mut g = gate();
        let mut destroy = create("k1", None);
        destroy.kind = JobKind::DecoyDestroy;
        destroy.decoy = None;
        assert_eq!(
            g.admit(&signer().sign(&destroy), NOW),
            Err(Rejection::MissingReason)
        );
        destroy.idempotency_key = "k2".into();
        destroy.reason = Some(Reason {
            code: ReasonCode::OperatorManual,
            text: "done".into(),
        });
        assert!(g.admit(&signer().sign(&destroy), NOW).is_ok());
    }

    #[test]
    fn expired_guest_cannot_be_started_by_a_still_valid_job() {
        let mut job = create("k1", Some("emulator:redis/redis-7.0"));
        job.decoy.as_mut().unwrap().hard_deadline = NOW;
        assert_eq!(
            gate().admit(&signer().sign(&job), NOW),
            Err(Rejection::Expired)
        );
    }

    #[test]
    fn legacy_admission_remains_ambiguous_and_corrupt_journal_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replays.json");
        let job = create("k1", Some("emulator:redis/redis-7.0"));
        std::fs::write(&path, serde_json::json!({"k1":job.expires_at}).to_string()).unwrap();
        let mut g = gate();
        g.replays = ReplayStore::open(path.clone()).unwrap();
        assert_eq!(g.admit(&signer().sign(&job), NOW), Err(Rejection::Replay));
        assert!(g.replays.saved_result(&job).is_none());
        std::fs::write(&path, b"truncated").unwrap();
        assert!(ReplayStore::open(path).is_err());
    }

    #[test]
    fn replay_protection_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replays.json");
        let job = signer().sign(&create("k1", Some("emulator:redis/redis-7.0")));
        {
            let mut g = gate();
            g.replays = ReplayStore::open(path.clone()).unwrap();
            assert!(g.admit(&job, NOW).is_ok());
        }
        let mut g = gate();
        g.replays = ReplayStore::open(path).unwrap();
        assert_eq!(g.admit(&job, NOW + 10), Err(Rejection::Replay));
    }
}
