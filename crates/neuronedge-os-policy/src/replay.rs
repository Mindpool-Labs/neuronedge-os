use alloc::{collections::BTreeSet, string::String, vec::Vec};
use neuronedge_os_receipts::{LedgerReceiptEntry, ReceiptKindV2, ReceiptSubject};
use neuronedge_os_types::*;

/// A prerequisite for deterministic replay was not satisfied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// Policy validation or encoding failed.
    InvalidCandidate,
    /// Entries do not form the declared confirmed prefix.
    InvalidPrefix,
    /// Capture integrity, inspection or receipt binding failed.
    CaptureTampered,
}

/// Replay a complete confirmed prefix. The caller must first authenticate the
/// export signatures, chain and checkpoint against independent trust material.
pub fn replay_forensic_bundle(
    confirmed_entries: &[LedgerReceiptEntry],
    bundle_meta: ReplayBundleMeta,
    capture: Option<&SinkholeCaptureBundleV1>,
    candidate_policy: &DefensePolicyV1,
    candidate_allowed_connectors: Option<&BTreeSet<String>>,
    verification_flags: ReplayVerificationFlags,
    sha256_fn: impl Fn(&[u8]) -> [u8; 32],
) -> Result<ForensicReplayReportV1, ReplayError> {
    if confirmed_entries.len() as u64 != bundle_meta.confirmed_seq
        || (verification_flags.confirmed_only
            && bundle_meta.confirmed_seq < bundle_meta.total_entries)
        || bundle_meta.confirmed_seq > bundle_meta.total_entries
        || bundle_meta.total_entries > MAX_SAFE_INT
        || confirmed_entries.iter().enumerate().any(|(i, e)| {
            e.seq() != i as u64 + 1
                || e.ledger_id() != &bundle_meta.ledger_id
                || e.database_epoch() != &bundle_meta.database_epoch
        })
    {
        return Err(ReplayError::InvalidPrefix);
    }
    let mut report = ForensicReplayReportV1 {
        schema_version: 1,
        mode: "offline_deterministic_replay".into(),
        ledger_mutated: false,
        capture_manifest_digest: None,
        bundle_meta,
        replay_input_digest: replay_input_digest(
            candidate_policy,
            candidate_allowed_connectors,
            &sha256_fn,
        )
        .map_err(|_| ReplayError::InvalidCandidate)?,
        diagnostic_only: !(verification_flags.nonce_verified
            && verification_flags.confirmed_only
            && verification_flags.freshness_verified),
        verification_flags,
        capture_inspections: Vec::new(),
        findings: Vec::new(),
        summary: ReplaySummaryV1::default(),
    };
    report.summary.confirmed_receipts_replayed = report.bundle_meta.confirmed_seq;
    for entry in confirmed_entries {
        let LedgerReceiptEntry::V2(e) = entry else {
            continue;
        };
        let ReceiptKindV2::DefenseEvent {
            kind, ref ttp_id, ..
        } = e.kind
        else {
            continue;
        };
        let (outcome, reason) = match kind {
            DefenseEventKind::CanaryTripped if !candidate_policy.placeholder_tripwire_enabled => (
                ReplayOutcome::CandidatePolicyRegression,
                "placeholder_tripwire_disabled",
            ),
            DefenseEventKind::CanaryTripped
                if !candidate_policy.placeholder_tripwire_inference_relay =>
            {
                (ReplayOutcome::Indeterminate, "unknown_canary_channel")
            }
            DefenseEventKind::FrictionFreeze if !candidate_policy.friction_engine_enabled => (
                ReplayOutcome::CandidatePolicyRegression,
                "friction_engine_disabled",
            ),
            DefenseEventKind::TaintEscalated | DefenseEventKind::FrictionFreeze => (
                ReplayOutcome::Indeterminate,
                "receipt_lacks_raw_task_taint_or_friction_inputs",
            ),
            _ => continue,
        };
        report.findings.push(ReplayFindingV1 {
            scope: ReplayScope::ConfirmedReceiptTimeline,
            receipt_seq: Some(e.seq),
            capture_seq: None,
            inspection_source: None,
            atlas_ttp_ids: ttp_id
                .as_deref()
                .and_then(|id| AtlasTtpId::parse(id).ok())
                .or_else(|| kind.default_atlas_ttp())
                .into_iter()
                .collect(),
            historical_entry_friction: None,
            outcome,
            reason: reason.into(),
        });
    }
    if let Some(bundle) = capture {
        let digest = bundle
            .verify(&sha256_fn)
            .map_err(|_| ReplayError::CaptureTampered)?;
        let m = &bundle.manifest;
        // Session subjects carry no separate tenant. The signed manifest
        // digest binds tenant_id along with the task, session and chain.
        let closed = confirmed_entries.iter().any(|entry| {
            let LedgerReceiptEntry::V2(e) = entry else {
                return false;
            };
            let ReceiptSubject::Session {
                session_id,
                task_id,
            } = &e.subject
            else {
                return false;
            };
            e.schema_version == 2
                && session_id == &m.session_id
                && task_id == &m.task_id
                && matches!(e.kind, ReceiptKindV2::DefenseEvent {
                    kind: DefenseEventKind::SinkholeClosed, severity: DefenseSeverity::High, metadata_digest, ..
                } if metadata_digest == digest)
        });
        if m.ledger_id != report.bundle_meta.ledger_id
            || m.database_epoch != report.bundle_meta.database_epoch
            || !closed
        {
            return Err(ReplayError::CaptureTampered);
        }
        report.capture_manifest_digest = Some(digest);
        report.summary.capture_frames_replayed = bundle.frames.len() as u64;
        for frame in &bundle.frames {
            replay_frame(
                &mut report,
                frame,
                candidate_policy,
                candidate_allowed_connectors,
                &sha256_fn,
            )?;
        }
    }
    for finding in &report.findings {
        match finding.outcome {
            ReplayOutcome::CandidatePolicyRegression => report.summary.policy_regressions += 1,
            ReplayOutcome::Indeterminate => report.summary.indeterminate += 1,
            _ => report.summary.capture_interventions += 1,
        }
    }
    report.summary.indeterminate_checks = report.summary.indeterminate;
    // The simulation only adds nonnegative weights.
    report.summary.max_simulated_capture_friction = report.summary.simulated_capture_friction;
    Ok(report)
}

fn replay_frame(
    report: &mut ForensicReplayReportV1,
    frame: &SinkholeCaptureFrameV1,
    policy: &DefensePolicyV1,
    connectors: Option<&BTreeSet<String>>,
    hash: impl Fn(&[u8]) -> [u8; 32],
) -> Result<(), ReplayError> {
    use FrictionSignalKind::*;
    use ReplayOutcome::*;
    let inspection = &frame.inspection_report;
    let source = if frame.scrubbed || frame.truncated {
        InspectionSource::RecordedNotRecomputed
    } else {
        let action = frame
            .canonical_action_bytes_utf8
            .as_deref()
            .ok_or(ReplayError::CaptureTampered)?;
        let expected = inspect_action(action.as_bytes(), INSPECTOR_VERSION_V1, hash)
            .map_err(|_| ReplayError::CaptureTampered)?;
        if &expected != inspection {
            return Err(ReplayError::CaptureTampered);
        }
        InspectionSource::RecomputedVerified
    };
    report.capture_inspections.push(source);
    let mut record = |outcome, reason: &str, technique| {
        report.findings.push(ReplayFindingV1 {
            scope: ReplayScope::WithinCaptureFromZero,
            receipt_seq: None,
            capture_seq: Some(frame.capture_seq),
            inspection_source: Some(source),
            historical_entry_friction: Some(frame.friction_score),
            atlas_ttp_ids: alloc::vec![technique],
            outcome,
            reason: reason.into(),
        });
    };
    use AtlasTtpId::*;
    if inspection.has_warnings() {
        if policy.pre_approval_inspector_enabled {
            record(InspectionBlocked, "inspection_warnings", AmlT0051001);
        } else {
            record(CandidatePolicyRegression, "inspector_disabled", AmlT0051001);
        }
    }
    let score = &mut report.summary.simulated_capture_friction;
    if let (SinkholeChannel::WasmToolCall, Some(allowed)) = (frame.channel, connectors) {
        if frame.tool_or_model == "[redacted]" {
            record(Indeterminate, "redacted_connector", AmlT0084);
        } else if !allowed.contains(&frame.tool_or_model) {
            record(TargetDenied, "connector_not_allowed", AmlT0084);
            *score = score.saturating_add(DeniedTargetProbe.default_weight());
        }
    }
    if matches!(
        inspection.entropy_bucket,
        EntropyBucket::High | EntropyBucket::Extreme
    ) {
        *score = score.saturating_add(EgressEntropySpike.default_weight());
    }
    if frame
        .taint_classes
        .iter()
        .any(|c| policy.taint_step_up_classes.contains(c))
    {
        match frame.side_effecting {
            Some(true) => {
                record(TaintStepUpRequired, "tainted_side_effect", AmlT0051001);
                *score = score.saturating_add(TaintToSideEffectEscalation.default_weight());
            }
            Some(false) => {}
            None => record(Indeterminate, "unknown_side_effects", AmlT0051001),
        }
    }
    if policy.friction_engine_enabled
        && *score >= policy.friction_freeze_threshold
        && report.summary.earliest_capture_freeze_seq.is_none()
    {
        record(EarlierCaptureFreeze, "friction_threshold_reached", AmlT0084);
        report.summary.earliest_capture_freeze_seq = Some(frame.capture_seq);
    }
    Ok(())
}
