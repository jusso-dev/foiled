//! One agent: lease, check, execute, report; flush buffered evidence; send
//! heartbeats. Each step is a method so tests can drive it deterministically.

use std::sync::Arc;

use foiled_core::agent::{Heartbeat, JobBody, JobKind, JobOutcome, JobResult, SandboxRuntime};
use foiled_core::capture::{CaptureEvent, MAX_BATCH};

use crate::buffer::SharedBuffer;
use crate::client::{ClientError, ControlPlane};
use crate::executor;
use crate::gate::{JobGate, Rejection};
use crate::runtime::Runtime;
use foiled_core::decoy::DecoyState;

pub struct Agent {
    pub host_id: String,
    pub gate: JobGate,
    pub runtime: Arc<dyn Runtime>,
    /// Which runtime `runtime` is. Reported in heartbeats, and a `fake`
    /// runtime marks every job result as a dry run.
    pub sandbox_runtime: SandboxRuntime,
    pub cp: ControlPlane,
    pub buffer: SharedBuffer,
    pub publicly_exposed: bool,
    pub kvm_present: bool,
    pub state_dir: std::path::PathBuf,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    pub executed: usize,
    pub rejected: usize,
}

impl Agent {
    /// Lease jobs and run each one that passes the gate. Rejections are
    /// reported back so the control plane can audit them.
    pub async fn run_jobs(&mut self, now: i64) -> Result<TickReport, ClientError> {
        let mut report = TickReport::default();
        let started = std::time::Instant::now();
        let clock = || now.saturating_add(started.elapsed().as_millis() as i64);
        for (job, saved) in self.gate.replays.pending() {
            let result = match saved {
                Some(result) => result,
                None => {
                    let rt = self.runtime.clone();
                    let interrupted = job.clone();
                    let mut result = tokio::task::spawn_blocking(move || {
                        recover_interrupted(rt.as_ref(), &interrupted)
                    })
                    .await
                    .map_err(unavailable)?
                    .map_err(unavailable)?;
                    result.dry_run = self.sandbox_runtime == SandboxRuntime::Fake;
                    self.gate
                        .replays
                        .record(&job, Some(result.clone()), clock())
                        .map_err(unavailable)?;
                    result
                }
            };
            self.report_result(&job, &result, clock()).await?;
        }

        for signed in self.cp.lease().await? {
            let (job, result) = match self.gate.admit(&signed, clock()) {
                Ok(job) => {
                    report.executed += 1;
                    let rt = self.runtime.clone();
                    let admitted = job.clone();
                    let mut result = tokio::task::spawn_blocking(move || {
                        executor::execute(rt.as_ref(), &admitted)
                    })
                    .await
                    .map_err(unavailable)?;
                    result.dry_run = self.sandbox_runtime == SandboxRuntime::Fake;
                    (job, result)
                }
                Err(Rejection::Journal(e)) => return Err(unavailable(e)),
                Err(rejection) => {
                    // Neither an unverified job ID nor another host's job can
                    // authorise a terminal acknowledgement.
                    let Ok(job) = self.gate.keys.verify(&signed) else {
                        continue;
                    };
                    if job.host_id != self.host_id {
                        continue;
                    }
                    if let Some(result) = self.gate.replays.saved_result(&job) {
                        self.report_result(&job, &result, clock()).await?;
                        continue;
                    }
                    report.rejected += 1;
                    // A legacy tombstone has no execution outcome. Never
                    // turn it into a claim that a guest was never started.
                    let (outcome, detail) = if rejection == Rejection::Replay {
                        (
                            JobOutcome::Failed,
                            "replay journal has no recoverable outcome; inspect runtime".into(),
                        )
                    } else {
                        (JobOutcome::Rejected, rejection.to_string())
                    };
                    let result = JobResult {
                        job_id: job.job_id.clone(),
                        outcome,
                        detail: Some(detail),
                        decoy_state: None,
                        dry_run: false,
                        failure_code: None,
                    };
                    (job, result)
                }
            };
            self.gate
                .replays
                .record(&job, Some(result.clone()), clock())
                .map_err(unavailable)?;
            self.report_result(&job, &result, clock()).await?;
        }
        Ok(report)
    }

    async fn report_result(
        &mut self,
        job: &JobBody,
        result: &JobResult,
        now: i64,
    ) -> Result<(), ClientError> {
        if let Err(e) = self.cp.ack(result).await {
            if matches!(e, ClientError::Refused(404 | 409, _)) {
                // Keep the receipt for operator reconciliation and retry
                // without blocking every other lifecycle action on the host.
                eprintln!(
                    "foiled-hostd: unresolved acknowledgement for {}: {e}",
                    job.job_id
                );
                return Ok(());
            }
            return Err(e);
        }
        self.gate
            .replays
            .acknowledged(job, result, now)
            .map_err(unavailable)
    }

    /// Queue a capture envelope locally. Sending happens in [`Agent::flush`].
    pub fn capture(&mut self, event: &CaptureEvent) -> std::io::Result<()> {
        self.buffer.push(event)
    }

    /// Send buffered events oldest first until the buffer is empty or the
    /// control plane is unreachable. Returns how many were accepted.
    ///
    /// - Unreachable, 5xx or 429 (back-pressure): stop, keep everything,
    ///   try again next tick.
    /// - 401, or a 403 about the caller (certificate revoked, retired or
    ///   unknown, scope missing): stop and keep everything. The data is
    ///   fine; the identity is not.
    /// - Any other refusal, including a 403 `not_assigned` for a decoy that
    ///   is no longer this agent's: the batch holds an event ingest will
    ///   never take. Resend one at a time and drop only the refused events,
    ///   logged and counted in `dropped_events`, so one stale event cannot
    ///   stall the buffer.
    ///
    /// Delivery is at least once. Ingest is idempotent on `event_id`, so a
    /// resend after a crash or a split batch creates no duplicates.
    pub async fn flush(&mut self) -> Result<usize, ClientError> {
        self.flush_batches(usize::MAX).await
    }

    /// Limit a poll tick's work even when new evidence keeps arriving.
    pub async fn flush_batches(&mut self, max_batches: usize) -> Result<usize, ClientError> {
        let unavailable = |e: std::io::Error| ClientError::Unavailable(e.to_string());
        let mut sent = 0;
        for _ in 0..max_batches {
            let (head, peeked) = self.buffer.peek_batch(MAX_BATCH).map_err(unavailable)?;
            if peeked.raw_lines == 0 {
                return Ok(sent);
            }
            if peeked.items.is_empty() {
                // Segment held only corrupt lines; drop them so flush does not stall.
                self.buffer
                    .commit(head, peeked.raw_lines)
                    .map_err(unavailable)?;
                self.buffer.note_dropped(peeked.corrupt);
                continue;
            }
            let batch: Vec<CaptureEvent> = peeked.items.iter().map(|(e, _)| e.clone()).collect();
            let mut refused = 0;
            let mut committed_lines = 0usize;
            match self.cp.send_events(&batch).await {
                Ok(()) => {}
                Err(e) if e.is_identity_problem() => return Err(e),
                Err(ClientError::Refused(..)) => {
                    for (event, line_after) in &peeked.items {
                        match self.cp.send_events(std::slice::from_ref(event)).await {
                            Ok(()) => {
                                committed_lines = *line_after;
                            }
                            Err(e) if e.is_identity_problem() => {
                                self.buffer
                                    .commit(head, committed_lines)
                                    .map_err(unavailable)?;
                                return Err(e);
                            }
                            Err(e @ ClientError::Refused(..)) => {
                                eprintln!(
                                    "foiled-hostd: dropping event {} refused by ingest: {}",
                                    event.event_id,
                                    e.code().unwrap_or_else(|| e.to_string())
                                );
                                self.buffer.note_dropped(1);
                                refused += 1;
                                committed_lines = *line_after;
                            }
                            Err(e) => {
                                self.buffer
                                    .commit(head, committed_lines)
                                    .map_err(unavailable)?;
                                return Err(e);
                            }
                        }
                    }
                }
                Err(e) => return Err(e),
            }
            self.buffer
                .commit(head, peeked.raw_lines)
                .map_err(unavailable)?;
            if peeked.corrupt > 0 {
                self.buffer.note_dropped(peeked.corrupt);
            }
            sent += batch.len() - refused;
        }
        Ok(sent)
    }

    pub fn heartbeat_body(&self, now: i64) -> Heartbeat {
        Heartbeat {
            host_id: self.host_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            kvm_present: self.kvm_present,
            publicly_exposed: self.publicly_exposed,
            free_disk_bytes: fs4::available_space(&self.state_dir).unwrap_or(0),
            running_decoys: self.runtime.running(),
            deadline_stops: self.runtime.deadline_stops(),
            host_time: now,
            buffered_events: self.buffer.len().unwrap_or(0),
            dropped_events: self.buffer.dropped(),
            sandbox_runtime: Some(self.sandbox_runtime),
        }
    }

    pub async fn heartbeat(&self, now: i64) -> Result<(), ClientError> {
        let hb = self.heartbeat_body(now);
        self.cp.heartbeat(&hb).await?;
        self.runtime.acknowledge_deadline_stops(&hb.deadline_stops);
        Ok(())
    }
}

fn unavailable(e: impl std::fmt::Display) -> ClientError {
    ClientError::Unavailable(e.to_string())
}

/// Reconstruct a terminal result only when the runtime can prove its
/// postcondition. Never repeat an interrupted destructive operation.
fn recover_interrupted(rt: &dyn Runtime, job: &JobBody) -> crate::runtime::RtResult<JobResult> {
    let guests = rt.guests()?;
    let observed = guests.iter().find(|g| g.decoy_id == job.decoy_id);
    let state = match (job.kind, observed) {
        (JobKind::DecoyCreate | JobKind::DecoyRotate | JobKind::DecoyReset, Some(g))
            if g.running
                && g.ready
                && g.job_id.as_ref() == Some(&job.job_id)
                && g.params == job.decoy =>
        {
            Some(DecoyState::Healthy)
        }
        (JobKind::DecoyDestroy, None) => Some(DecoyState::Destroyed),
        (JobKind::DecoyStop, g) if !g.is_some_and(|x| x.running) => Some(DecoyState::Stopped),
        _ => None,
    };
    Ok(JobResult {
        job_id: job.job_id.clone(),
        outcome: if state.is_some() {
            JobOutcome::Succeeded
        } else {
            JobOutcome::Failed
        },
        decoy_state: state,
        dry_run: false,
        failure_code: None,
        detail: Some(
            if state.is_some() {
                "reconciled after interrupted execution"
            } else {
                "interrupted execution; runtime cannot confirm outcome"
            }
            .into(),
        ),
    })
}
