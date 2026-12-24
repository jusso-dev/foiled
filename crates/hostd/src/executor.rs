//! Map one admitted job onto runtime calls (`docs/rotation.md`).
//!
//! Rebuilds always destroy the guest and create a fresh one from the pinned
//! artefact; a compromised guest is never restarted from its disk. If a
//! containment step fails, report only the state established before failure.

use foiled_core::agent::{JobBody, JobKind, JobOutcome, JobResult};
use foiled_core::decoy::DecoyState;

use crate::runtime::{DecoySpec, Runtime, RuntimeError, SnapshotKind};

fn ok(job: &JobBody, state: Option<DecoyState>) -> JobResult {
    JobResult {
        job_id: job.job_id.clone(),
        outcome: JobOutcome::Succeeded,
        decoy_state: state,
        detail: None,
        dry_run: false,
        failure_code: None,
    }
}

fn failed(job: &JobBody, state: Option<DecoyState>, e: RuntimeError) -> JobResult {
    JobResult {
        job_id: job.job_id.clone(),
        outcome: JobOutcome::Failed,
        decoy_state: state,
        detail: Some(e.message),
        dry_run: false,
        failure_code: e.code,
    }
}

fn compromised(job: &JobBody) -> bool {
    job.reason
        .as_ref()
        .is_some_and(|r| r.code.indicates_compromise())
}

/// Evidence steps are best effort: losing them must not block containment.
/// What was lost goes in the job result, so nobody assumes it was kept.
fn gather(rt: &dyn Runtime, id: &str, snapshot: bool) -> Option<String> {
    let mut lost = Vec::new();
    if let Err(e) = rt.capture_flush(id) {
        lost.push(format!("capture flush failed: {e}"));
    }
    if snapshot && let Err(e) = rt.snapshot(id, SnapshotKind::Forensic) {
        lost.push(format!("no forensic snapshot: {e}"));
    }
    (!lost.is_empty()).then(|| lost.join("; "))
}

fn with_detail(mut result: JobResult, note: Option<String>) -> JobResult {
    if let Some(note) = note {
        result.detail = Some(match result.detail {
            Some(d) => format!("{d}; {note}"),
            None => note,
        });
    }
    result
}

/// Stop, flush capture, take a forensic snapshot when the reason suggests
/// compromise (best effort), destroy. Returns an error only for steps that
/// matter for containment, and otherwise a note about any evidence lost.
fn tear_down(
    rt: &dyn Runtime,
    job: &JobBody,
) -> Result<Option<String>, (Option<DecoyState>, RuntimeError)> {
    let id = job.decoy_id.as_str();
    rt.stop(id).map_err(|e| (None, e))?;
    let note = gather(rt, id, compromised(job));
    rt.destroy(id)
        .map(|()| note)
        .map_err(|e| (Some(DecoyState::Stopped), e))
}

fn build(rt: &dyn Runtime, job: &JobBody) -> Result<(), RuntimeError> {
    let params = job
        .decoy
        .clone()
        .ok_or_else(|| RuntimeError::new("job has no run parameters"))?;
    rt.create(&DecoySpec {
        job_id: job.job_id.clone(),
        decoy_id: job.decoy_id.clone(),
        params,
    })?;
    rt.start(&job.decoy_id)
}

pub fn execute(rt: &dyn Runtime, job: &JobBody) -> JobResult {
    let id = job.decoy_id.as_str();
    match job.kind {
        JobKind::DecoyCreate => match build(rt, job) {
            Ok(()) => ok(job, Some(DecoyState::Healthy)),
            Err(e) => {
                let stopped = rt.stop(id).is_ok();
                failed(job, stopped.then_some(DecoyState::Failed), e)
            }
        },
        JobKind::DecoyStart => match rt.start(id) {
            Ok(()) => ok(job, Some(DecoyState::Healthy)),
            Err(e) => {
                let stopped = rt.stop(id).is_ok();
                failed(job, stopped.then_some(DecoyState::Failed), e)
            }
        },
        JobKind::DecoyStop => match rt.stop(id) {
            Ok(()) => ok(job, Some(DecoyState::Stopped)),
            Err(e) => failed(job, None, e),
        },
        JobKind::DecoyRotate | JobKind::DecoyReset => {
            let checked = match rt.preflight() {
                // Routine: the predecessor is untouched, so its state does
                // not change.
                Err(e) if !compromised(job) => return failed(job, None, e),
                r => r,
            };
            // A compromised predecessor is contained even when no successor
            // can start: stopped, snapshotted and destroyed first.
            let note = match tear_down(rt, job) {
                Ok(note) => note,
                Err((state, e)) => return failed(job, state, e),
            };
            let result = match checked {
                Err(e) => failed(job, Some(DecoyState::Failed), e),
                Ok(()) => match build(rt, job) {
                    Ok(()) => ok(job, Some(DecoyState::Healthy)),
                    Err(e) => {
                        let stopped = rt.stop(id).is_ok();
                        failed(job, stopped.then_some(DecoyState::Failed), e)
                    }
                },
            };
            with_detail(result, note)
        }
        JobKind::DecoyMarkCompromised => {
            if let Err(e) = rt.stop(id) {
                return failed(job, None, e);
            }
            let note = gather(rt, id, true);
            with_detail(ok(job, Some(DecoyState::Quarantined)), note)
        }
        JobKind::DecoyDestroy => match tear_down(rt, job) {
            Ok(note) => with_detail(ok(job, Some(DecoyState::Destroyed)), note),
            Err((state, e)) => failed(job, state, e),
        },
        JobKind::DecoySnapshot => match rt.snapshot(id, SnapshotKind::Forensic) {
            Ok(_) => ok(job, None),
            Err(e) => failed(job, None, e),
        },
        JobKind::CaptureFlush => match rt.capture_flush(id) {
            Ok(()) => ok(job, None),
            Err(e) => failed(job, None, e),
        },
        JobKind::HostDrain => {
            let mut last = None;
            let running = match rt.running_now() {
                Ok(running) => running,
                Err(e) => return failed(job, None, e),
            };
            for d in running {
                if let Err(e) = rt.stop(&d) {
                    last = Some(e);
                }
            }
            match last {
                None => ok(job, None),
                Some(e) => failed(job, None, e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{Call, FakeRuntime};
    use foiled_core::agent::DecoyParams;
    use foiled_core::catalogue::DecoyKind;
    use foiled_core::decoy::{Reason, ReasonCode};

    fn job(kind: JobKind, code: Option<ReasonCode>) -> JobBody {
        JobBody {
            job_id: "j1".into(),
            host_id: "host-1".into(),
            tenant_id: "t1".into(),
            decoy_id: "d1".into(),
            kind,
            reason: code.map(|code| Reason {
                code,
                text: "test".into(),
            }),
            decoy: Some(DecoyParams {
                catalogue_id: "foiled/demo-app/1.0.0".into(),
                decoy_kind: DecoyKind::Sandbox,
                generation: 2,
                artefact: Some(format!("sha256:{}", "a".repeat(64))),
                image: None,
                listen_ports: vec![],
                hard_deadline: 0,
            }),
            idempotency_key: "k".into(),
            issued_at: 0,
            expires_at: 1,
        }
    }

    #[test]
    fn create_builds_and_starts() {
        let rt = FakeRuntime::default();
        let r = execute(&rt, &job(JobKind::DecoyCreate, None));
        assert_eq!(r.decoy_state, Some(DecoyState::Healthy));
        assert!(matches!(rt.calls()[0], Call::Create { generation: 2, .. }));
        assert_eq!(rt.calls()[1], Call::Start("d1".into()));
        assert_eq!(rt.running(), vec!["d1".to_string()]);
    }

    #[test]
    fn rotation_after_compromise_snapshots_then_rebuilds_from_the_artefact() {
        let rt = FakeRuntime::default();
        let r = execute(
            &rt,
            &job(JobKind::DecoyRotate, Some(ReasonCode::EgressBlocked)),
        );
        assert_eq!(r.outcome, JobOutcome::Succeeded);
        let calls = rt.calls();
        assert_eq!(calls[0], Call::Stop("d1".into()), "freeze first");
        assert_eq!(calls[1], Call::CaptureFlush("d1".into()));
        assert_eq!(calls[2], Call::Snapshot("d1".into()));
        assert_eq!(
            calls[3],
            Call::Destroy("d1".into()),
            "never reboot the old guest"
        );
        assert!(matches!(calls[4], Call::Create { .. }));
        assert_eq!(calls[5], Call::Start("d1".into()));
    }

    #[test]
    fn routine_rotation_skips_the_forensic_snapshot() {
        let rt = FakeRuntime::default();
        execute(
            &rt,
            &job(JobKind::DecoyRotate, Some(ReasonCode::MaxLifetime)),
        );
        assert!(!rt.calls().iter().any(|c| matches!(c, Call::Snapshot(_))));
    }

    #[test]
    fn failed_destroy_leaves_the_decoy_stopped_and_never_rebuilt() {
        let rt = FakeRuntime::failing_when(|c| matches!(c, Call::Destroy(_)));
        let r = execute(
            &rt,
            &job(JobKind::DecoyRotate, Some(ReasonCode::OperatorManual)),
        );
        assert_eq!(r.outcome, JobOutcome::Failed);
        assert_eq!(r.decoy_state, Some(DecoyState::Stopped));
        assert!(
            !rt.calls()
                .iter()
                .any(|c| matches!(c, Call::Create { .. } | Call::Start(_)))
        );
    }

    #[test]
    fn evidence_failures_do_not_block_containment() {
        let rt =
            FakeRuntime::failing_when(|c| matches!(c, Call::CaptureFlush(_) | Call::Snapshot(_)));
        let r = execute(
            &rt,
            &job(JobKind::DecoyDestroy, Some(ReasonCode::YaraMatch)),
        );
        assert_eq!(r.outcome, JobOutcome::Succeeded);
        assert_eq!(r.decoy_state, Some(DecoyState::Destroyed));
        let detail = r.detail.unwrap();
        assert!(detail.contains("no forensic snapshot"), "{detail}");
        for kind in [JobKind::DecoyRotate, JobKind::DecoyMarkCompromised] {
            let r = execute(&rt, &job(kind, Some(ReasonCode::YaraMatch)));
            assert_eq!(r.outcome, JobOutcome::Succeeded);
            assert!(r.detail.unwrap().contains("no forensic snapshot"));
        }
        // A routine rotation takes no snapshot, so it has none to lose.
        let rt = FakeRuntime::failing_when(|c| matches!(c, Call::Snapshot(_)));
        let r = execute(
            &rt,
            &job(JobKind::DecoyRotate, Some(ReasonCode::MaxLifetime)),
        );
        assert_eq!(r.detail, None);
    }

    #[test]
    fn mark_compromised_quarantines_without_destroying() {
        let rt = FakeRuntime::default();
        let r = execute(
            &rt,
            &job(
                JobKind::DecoyMarkCompromised,
                Some(ReasonCode::ReverseShell),
            ),
        );
        assert_eq!(r.decoy_state, Some(DecoyState::Quarantined));
        assert!(!rt.calls().iter().any(|c| matches!(c, Call::Destroy(_))));
    }

    #[test]
    fn failed_create_reports_failed() {
        let rt = FakeRuntime::failing_when(|c| matches!(c, Call::Start(_)));
        let r = execute(&rt, &job(JobKind::DecoyCreate, None));
        assert_eq!(r.outcome, JobOutcome::Failed);
        assert_eq!(r.decoy_state, Some(DecoyState::Failed));
    }

    #[test]
    fn failure_codes_from_the_runtime_reach_the_result() {
        struct NoEgress;
        impl Runtime for NoEgress {
            fn create(&self, _: &DecoySpec) -> crate::runtime::RtResult<crate::runtime::ExecMeta> {
                Err(RuntimeError::egress(
                    "no rule denies new outbound IPv4 connections",
                ))
            }
            fn start(&self, _: &str) -> crate::runtime::RtResult<()> {
                panic!("must not start a decoy whose egress is unverified")
            }
            fn stop(&self, _: &str) -> crate::runtime::RtResult<()> {
                Ok(())
            }
            fn destroy(&self, _: &str) -> crate::runtime::RtResult<()> {
                Ok(())
            }
            fn snapshot(&self, _: &str, _: SnapshotKind) -> crate::runtime::RtResult<String> {
                Ok(String::new())
            }
            fn capture_flush(&self, _: &str) -> crate::runtime::RtResult<()> {
                Ok(())
            }
            fn running(&self) -> Vec<String> {
                vec![]
            }
        }
        for kind in [
            JobKind::DecoyCreate,
            JobKind::DecoyRotate,
            JobKind::DecoyReset,
        ] {
            let r = execute(&NoEgress, &job(kind, Some(ReasonCode::OperatorManual)));
            assert_eq!(r.outcome, JobOutcome::Failed);
            assert_eq!(r.decoy_state, Some(DecoyState::Failed));
            assert_eq!(
                r.failure_code,
                Some(foiled_core::agent::FailureCode::EgressUnverified)
            );
            assert!(r.detail.unwrap().starts_with("egress unverified: "));
        }
        let rt = FakeRuntime::failing_when(|c| matches!(c, Call::Start(_)));
        let r = execute(&rt, &job(JobKind::DecoyCreate, None));
        assert_eq!(r.failure_code, None, "other failures stay unclassified");
    }

    /// A runtime whose egress preflight always fails.
    struct Blocked(FakeRuntime);
    impl Runtime for Blocked {
        fn preflight(&self) -> crate::runtime::RtResult<()> {
            Err(RuntimeError::egress("iptables -S: timed out after 10s"))
        }
        fn create(&self, s: &DecoySpec) -> crate::runtime::RtResult<crate::runtime::ExecMeta> {
            self.0.create(s)
        }
        fn start(&self, d: &str) -> crate::runtime::RtResult<()> {
            self.0.start(d)
        }
        fn stop(&self, d: &str) -> crate::runtime::RtResult<()> {
            self.0.stop(d)
        }
        fn destroy(&self, d: &str) -> crate::runtime::RtResult<()> {
            self.0.destroy(d)
        }
        fn snapshot(&self, d: &str, k: SnapshotKind) -> crate::runtime::RtResult<String> {
            self.0.snapshot(d, k)
        }
        fn capture_flush(&self, d: &str) -> crate::runtime::RtResult<()> {
            self.0.capture_flush(d)
        }
        fn running(&self) -> Vec<String> {
            self.0.running()
        }
    }

    #[test]
    fn a_failing_preflight_never_tears_down_the_running_decoy() {
        for kind in [JobKind::DecoyRotate, JobKind::DecoyReset] {
            for reason in [Some(ReasonCode::MaxLifetime), None] {
                let rt = Blocked(FakeRuntime::default());
                let r = execute(&rt, &job(kind, reason));
                assert_eq!(r.outcome, JobOutcome::Failed);
                assert_eq!(r.decoy_state, None, "the predecessor keeps its state");
                assert_eq!(
                    r.failure_code,
                    Some(foiled_core::agent::FailureCode::EgressUnverified)
                );
                assert_eq!(rt.0.calls(), vec![], "nothing stopped or destroyed");
            }
        }
    }

    #[test]
    fn a_failing_preflight_still_contains_a_compromised_predecessor() {
        for kind in [JobKind::DecoyRotate, JobKind::DecoyReset] {
            let rt = Blocked(FakeRuntime::default());
            let r = execute(&rt, &job(kind, Some(ReasonCode::EgressBlocked)));
            assert_eq!(r.outcome, JobOutcome::Failed);
            assert_eq!(
                rt.0.calls(),
                vec![
                    Call::Stop("d1".into()),
                    Call::CaptureFlush("d1".into()),
                    Call::Snapshot("d1".into()),
                    Call::Destroy("d1".into()),
                ],
                "contained, then no successor built"
            );
            assert_eq!(r.decoy_state, Some(DecoyState::Failed));
            assert_eq!(
                r.failure_code,
                Some(foiled_core::agent::FailureCode::EgressUnverified)
            );
        }
    }

    #[test]
    fn a_failed_stop_of_a_compromised_predecessor_is_the_reported_failure() {
        let rt = Blocked(FakeRuntime::failing_when(|c| matches!(c, Call::Stop(_))));
        let r = execute(
            &rt,
            &job(JobKind::DecoyRotate, Some(ReasonCode::ReverseShell)),
        );
        assert_eq!(r.outcome, JobOutcome::Failed);
        assert_eq!(r.detail.as_deref(), Some("injected failure"));
        assert_eq!(r.failure_code, None, "the stop failure, not the preflight");
        assert_eq!(r.decoy_state, None);
        assert_eq!(rt.0.calls(), vec![Call::Stop("d1".into())]);
    }
}
