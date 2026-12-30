use super::*;
use neuronedge_os_crypto_traits::{Csprng, Hasher};
use neuronedge_os_types::{ContainmentDisposition, DefensePolicyV1, TaskId, TenantId};
use neuronedge_osd::ipc::ReceiptExportPayload;
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
use CliError::ResponseMismatch;

fn inspection_digest(s: &str) -> Result<neuronedge_os_types::InspectionDigestV1, &'static str> {
    neuronedge_os_types::InspectionDigestV1::parse_oags(s)
        .map_err(|_| "expected sha-256: followed by 64 lowercase hex digits")
}

#[derive(Subcommand)]
pub(super) enum ApprovalCommand {
    /// Generate a local advisory for a pending request.
    Summarize {
        #[command(flatten)]
        daemon: Daemon,
        approval_id: String,
        #[arg(long,value_parser=inspection_digest)]
        expected_inspection_digest: Option<neuronedge_os_types::InspectionDigestV1>,
    },
    List {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        org_id: String,
    },
    Inspect {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(
            required_unless_present = "approval_id",
            conflicts_with = "approval_id"
        )]
        id: Option<String>,
        #[arg(long)]
        approval_id: Option<String>,
    },
    Approve {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(
            required_unless_present = "approval_id",
            conflicts_with = "approval_id"
        )]
        id: Option<String>,
        #[arg(long)]
        approval_id: Option<String>,
        #[arg(long)]
        digest: String,
        #[arg(long,value_parser=inspection_digest)]
        inspection_digest: Option<neuronedge_os_types::InspectionDigestV1>,
        #[arg(long)]
        nonce_file: Option<PathBuf>,
        #[arg(long,value_parser=non_blank)]
        idempotency_key: Option<String>,
        #[arg(long,value_parser=utc_timestamp)]
        expires_at: Option<String>,
        #[arg(long)]
        assertion_file: PathBuf,
    },
    Deny {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        approval_id: String,
        #[arg(long)]
        nonce_file: PathBuf,
        #[arg(long)]
        reason: Option<String>,
    },
}
#[derive(Subcommand)]
pub(super) enum ReceiptCommand {
    /// Ask the coordinator to verify the current signed receipt head.
    Anchor {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long, value_parser = |value: &str| TenantId::parse(value).map_err(|_| "invalid tenant ID"))]
        tenant_id: TenantId,
    },
    Export {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        auditor_nonce: Option<String>,
    },
}

fn policy_digest(policy: &DefensePolicyV1) -> Result<String, CliError> {
    policy
        .digest(|bytes| neuronedge_os_crypto_fips::FipsHasher.sha256(bytes))
        .map(|v| v.to_oags_string())
        .map_err(|_| ResponseMismatch)
}
fn tenant(value: &str) -> Result<TenantId, CliError> {
    TenantId::parse(value).map_err(|_| CliError::Inference)
}

fn policy(path: &Path) -> Result<DefensePolicyV1, CliError> {
    input::read_json(path, 64 * 1024).map_err(CliError::PolicyFile)
}

pub(super) fn defense(cmd: DefenseCommand, json: bool) -> Result<(String, u8), CliError> {
    let response = match cmd {
        DefenseCommand::RevocationKey { command } => return revocation::init(command),
        DefenseCommand::SignRevocation(args) => return revocation::sign(args),
        DefenseCommand::ApplyRevocation {
            daemon,
            tenant_id,
            file,
        } => {
            let tenant_id = tenant(&tenant_id)?;
            let directive: neuronedge_os_types::RevocationDirectiveV1 = input::read_json(
                &file,
                neuronedge_os_types::MAX_REVOCATION_DIRECTIVE_BYTES as u64,
            )
            .map_err(|_| CliError::Revocation)?;
            if directive.tenant_id != tenant_id {
                return Err(CliError::Revocation);
            }
            let r = call_daemon(
                &daemon,
                &DaemonRequest::ApplyRevocationDirective {
                    tenant_id,
                    directive,
                },
            )?;
            if !matches!(r, ResponsePayload::Revocation { .. }) {
                return Err(ResponseMismatch);
            }
            r
        }
        DefenseCommand::SyncRevocations { daemon, tenant_id } => {
            let r = call_daemon(
                &daemon,
                &DaemonRequest::SyncRevocations {
                    tenant_id: tenant(&tenant_id)?,
                },
            )?;
            if !matches!(&r,ResponsePayload::RevocationsSynced{status} if matches!(status.as_str(),"active"|"unsupported"|"degraded"|"starting"))
            {
                return Err(ResponseMismatch);
            }
            r
        }
        DefenseCommand::Sinkhole { command } => return sinkhole(command, json),
        DefenseCommand::Status {
            daemon,
            tenant_id,
            task_id,
        } => {
            let tenant_id = tenant(&tenant_id)?;
            let task_id = task_id
                .as_deref()
                .map(TaskId::parse)
                .transpose()
                .map_err(|_| CliError::Inference)?;
            let response = call_daemon(
                &daemon,
                &DaemonRequest::DefenseStatus {
                    tenant_id: tenant_id.clone(),
                    task_id: task_id.clone(),
                },
            )?;
            match &response {
                ResponsePayload::DefenseStatus(p)
                    if p.tenant_id == tenant_id
                        && p.task_id == task_id
                        && policy_digest(&p.policy)? == p.effective_policy_digest
                        && p.friction_score.is_some() == task_id.is_some()
                        && p.lane_scrub_hits.is_some() == task_id.is_some()
                        && p.task_taint_classes.is_some() == task_id.is_some()
                        && p.task_taint_set_digest.is_some() == task_id.is_some()
                        && p.task_taint_set_digest
                            .as_deref()
                            .map(is_digest)
                            .unwrap_or(true) => {}
                _ => return Err(ResponseMismatch),
            }
            response
        }
        DefenseCommand::Policy { command } => match command {
            DefensePolicyCommand::Challenge {
                daemon,
                tenant_id,
                policy_file,
                ttl_ms,
            } => {
                let tenant_id = tenant(&tenant_id)?;
                let policy = policy(&policy_file)?;
                let new_digest = policy_digest(&policy)?;
                let response = call_daemon(
                    &daemon,
                    &DaemonRequest::DefensePolicyChallenge {
                        tenant_id: tenant_id.clone(),
                        policy,
                        ttl_ms,
                    },
                )?;
                if !matches!(&response, ResponsePayload::DefensePolicyChallenge(p) if p.tenant_id == tenant_id && is_digest(&p.old_policy_digest) && p.new_policy_digest == new_digest && !p.challenge_id.is_empty() && !p.nonce.is_empty() && p.challenge_hex.len()==64 && p.challenge_hex.bytes().all(|v|v.is_ascii_hexdigit()) && !p.ledger_id.is_empty() && !p.database_epoch.is_empty())
                {
                    return Err(ResponseMismatch);
                }
                response
            }
            DefensePolicyCommand::Apply {
                daemon,
                tenant_id,
                policy_file,
                challenge_id,
                assertion_file,
            } => {
                let tenant_id = tenant(&tenant_id)?;
                if challenge_id.is_some() != assertion_file.is_some() {
                    return Err(CliError::MissingRelaxationCredentials);
                }
                let policy = policy(&policy_file)?;
                let current = call_daemon(
                    &daemon,
                    &DaemonRequest::DefenseStatus {
                        tenant_id: tenant_id.clone(),
                        task_id: None,
                    },
                )?;
                let ResponsePayload::DefenseStatus(status) = current else {
                    return Err(ResponseMismatch);
                };
                if status.tenant_id != tenant_id
                    || status.task_id.is_some()
                    || policy_digest(&status.policy)? != status.effective_policy_digest
                {
                    return Err(ResponseMismatch);
                }
                if policy == status.policy {
                    return Err(CliError::NoPolicyChange);
                }
                let relaxation = policy.is_relaxation_from(&status.policy);
                if !relaxation && !policy.is_tightening_from(&status.policy) {
                    return Err(ResponseMismatch);
                }
                if relaxation != challenge_id.is_some() {
                    return Err(CliError::MissingRelaxationCredentials);
                }
                let new_digest = policy_digest(&policy)?;
                let applied = match (challenge_id, assertion_file) {
                    (None, None) => call_daemon(
                        &daemon,
                        &DaemonRequest::DefensePolicyTighten { tenant_id, policy },
                    )?,
                    (Some(challenge_id), Some(assertion_file)) => call_daemon(
                        &daemon,
                        &DaemonRequest::RelaxDefensePolicy {
                            tenant_id,
                            policy,
                            challenge_id,
                            hardware_assertion: assertion(&assertion_file)?,
                        },
                    )?,
                    _ => return Err(CliError::MissingRelaxationCredentials),
                };
                if !matches!(&applied, ResponsePayload::DefensePolicyApplied(p) if p.tenant_id == status.tenant_id && p.effective_policy_digest == new_digest && policy_digest(&p.policy)?==new_digest && p.policy_revision > status.policy_revision)
                {
                    return Err(ResponseMismatch);
                }
                applied
            }
        },
    };
    use neuronedge_osd::ipc::RevocationApplyStatus::{AlreadyApplied, Applied};
    let exit = match &response {
        ResponsePayload::Revocation { status } => {
            u8::from(!matches!(status, Applied | AlreadyApplied))
        }
        ResponsePayload::RevocationsSynced { status } => u8::from(status != "active"),
        _ => 0,
    };
    Ok((emit(json, &response, render::operator)?, exit))
}

pub(super) fn contain(
    daemon: Daemon,
    owner: Owner,
    task: String,
    reason: String,
    json: bool,
) -> Result<(String, u8), CliError> {
    let (tenant_id, session_id) = owner.parse()?;
    let task_id = TaskId::parse(&task).map_err(|_| CliError::Inference)?;
    let response = call_daemon(
        &daemon,
        &DaemonRequest::ContainSession {
            tenant_id: tenant_id.clone(),
            task_id: task_id.clone(),
            session_id: session_id.clone(),
            reason,
        },
    )?;
    let ResponsePayload::SessionContained(c) = &response else {
        return Err(ResponseMismatch);
    };
    if c.tenant_id != tenant_id || c.task_id != task_id || c.session_id != session_id {
        return Err(ResponseMismatch);
    }
    let ok = c.disposition == ContainmentDisposition::Contained
        && c.tombstone_committed
        && c.checkpoint_confirmed
        && c.in_flight_sends == 0
        && !c.subsystems.is_empty()
        && c.subsystems.iter().all(|s| s.success);
    Ok((
        emit(json, &response, render::operator)?,
        if ok { 0 } else { EXIT_FAILURE },
    ))
}

pub(super) fn approval(cmd: ApprovalCommand, json: bool) -> Result<(String, u8), CliError> {
    use ApprovalCommand::*;
    let response = match cmd {
        Summarize {
            daemon,
            approval_id,
            expected_inspection_digest,
        } => {
            let r = call_daemon(
                &daemon,
                &DaemonRequest::ApprovalAdvisorySummarize {
                    approval_id: approval_id.clone(),
                    expected_inspection_digest,
                },
            )?;
            if !matches!(&r,ResponsePayload::ApprovalAdvisorySummary(a) if a.approval_id==approval_id && a.validate().is_ok() && expected_inspection_digest.is_none_or(|v|v==a.bound_inspection_digest))
            {
                return Err(ResponseMismatch);
            }
            r
        }
        List { daemon, org_id } => {
            let r = call_daemon(
                &daemon,
                &DaemonRequest::ApprovalList {
                    org_id: org_id.clone(),
                },
            )?;
            if !matches!(&r,ResponsePayload::ApprovalList{approvals} if approvals.iter().all(|a|a.org_id==org_id))
            {
                return Err(ResponseMismatch);
            }
            r
        }
        Inspect {
            daemon,
            approval_id,
            id,
        } => inspect(&daemon, &approval_id.or(id).ok_or(ResponseMismatch)?)?,
        Deny {
            daemon,
            approval_id,
            nonce_file,
            reason,
        } => {
            let r = call_daemon(
                &daemon,
                &DaemonRequest::ApprovalDeny {
                    approval_id: approval_id.clone(),
                    nonce_echo: read_nonce(&nonce_file)?,
                    reason,
                },
            )?;
            if !matches!(&r,ResponsePayload::ApprovalDenied{approval_id:id,state} if id==&approval_id && state=="denied")
            {
                return Err(ResponseMismatch);
            }
            r
        }
        Approve {
            daemon,
            approval_id,
            digest,
            id,
            inspection_digest,
            nonce_file,
            idempotency_key,
            expires_at,
            assertion_file,
        } => {
            let approval_id = approval_id.or(id).ok_or(ResponseMismatch)?;
            let inspected = inspect(&daemon, &approval_id)?;
            let ResponsePayload::ApprovalInspect(a) = inspected else {
                return Err(ResponseMismatch);
            };
            if a.payload_truncated {
                return Err(CliError::TruncatedInspection);
            }
            let nonce = nonce_file
                .as_deref()
                .map(read_nonce)
                .transpose()?
                .unwrap_or_else(|| a.nonce.clone());
            if a.stale_inspection
                || inspection_digest.is_some_and(|v| Some(v) != a.inspection_digest)
                || a.nonce != nonce
                || a.canonical_digest.strip_prefix("sha-256:")
                    != Some(digest.strip_prefix("sha-256:").unwrap_or(&digest))
            {
                return Err(CliError::StaleInspection);
            }
            return Ok((
                submit_approval(
                    daemon,
                    (approval_id.clone(), inspection_digest),
                    nonce,
                    idempotency_key.unwrap_or_else(|| format!("approve-{approval_id}")),
                    expires_at.unwrap_or(a.challenge_expires_at),
                    assertion_file,
                    json,
                )?,
                0,
            ));
        }
    };
    Ok((emit(json, &response, render::operator)?, 0))
}
fn inspect(d: &Daemon, id: &str) -> Result<ResponsePayload, CliError> {
    let r = call_daemon(
        d,
        &DaemonRequest::ApprovalInspect {
            approval_id: id.into(),
        },
    )?;
    if !matches!(&r,ResponsePayload::ApprovalInspect(a) if a.approval_id==id && is_digest(&a.canonical_digest) && is_digest(&a.taint_set_digest) && is_digest(&a.defense_policy_digest))
    {
        return Err(ResponseMismatch);
    }
    Ok(r)
}
fn random_hex() -> Result<String, CliError> {
    let mut bytes = [0; 32];
    neuronedge_os_crypto_fips::FipsCsprng
        .fill_bytes(&mut bytes)
        .map_err(|_| CliError::InvalidNonce)?;
    Ok(hex::encode(bytes))
}
fn save(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let temp = path.with_file_name(format!(".export-{}", random_hex()?));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let result = file
        .write_all(bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    Ok(result?)
}
pub(super) fn receipt(cmd: ReceiptCommand, json: bool) -> Result<(String, u8), CliError> {
    use neuronedge_osd::ipc::ReceiptHeadAnchorStatus::*;
    let (daemon, out, auditor_nonce) = match cmd {
        ReceiptCommand::Anchor { daemon, tenant_id } => {
            let ResponsePayload::ReceiptHeadAnchored(p) =
                call_daemon(&daemon, &DaemonRequest::AnchorReceiptHead { tenant_id })?
            else {
                return Err(ResponseMismatch);
            };
            let exit = match p.status {
                Anchored
                    if matches!(
                        p.integrity_status.as_deref(),
                        Some("verified_baseline" | "verified" | "epoch_linked_unproven_gap")
                    ) && p.last_seq.is_some()
                        && p.confirmed_seq.is_some()
                        && p.head_hash.is_some() =>
                {
                    0
                }
                Anchored => return Err(ResponseMismatch),
                ContinuityViolation => EXIT_EVIDENCE_REJECTED,
                Disabled | UnsupportedByCoordinator => EXIT_FAILURE,
            };
            return Ok((emit(json, &p, render::anchor)?, exit));
        }
        ReceiptCommand::Export {
            daemon,
            out,
            auditor_nonce,
        } => (daemon, out, auditor_nonce),
    };
    let nonce = match auditor_nonce {
        Some(n)
            if n.len() == 64
                && n.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
        {
            n
        }
        Some(_) => return Err(CliError::InvalidNonce),
        None => random_hex()?,
    };
    let page = |after_seq, snapshot_head_seq| -> Result<ReceiptExportPayload, CliError> {
        match call_daemon(
            &daemon,
            &DaemonRequest::ExportReceipts {
                after_seq,
                snapshot_head_seq,
                auditor_nonce_hex: Some(nonce.clone()),
                limit: None,
            },
        )? {
            ResponsePayload::ReceiptExport(p) => Ok(p),
            _ => Err(ResponseMismatch),
        }
    };
    let mut bundle = page(None, None)?;
    let h = bundle.export_head.as_ref().ok_or(ResponseMismatch)?;
    if h.auditor_nonce_hex != nonce
        || bundle.snapshot_head_seq != Some(h.last_seq)
        || bundle.snapshot_head_hash.as_ref() != Some(&h.head_hash)
        || bundle.total_entries != h.total_entries
        || bundle.total_entries > verify::MAX_BUNDLE_BYTES / 128
    {
        return Err(ResponseMismatch);
    }
    let mut size = serde_json::to_vec(&bundle)
        .map_err(|_| CliError::Encode)?
        .len() as u64;
    while bundle.has_more {
        let last = bundle.entries.last().ok_or(ResponseMismatch)?.seq;
        let p = page(Some(last), bundle.snapshot_head_seq)?;
        if p.entries.is_empty()
            || p.entries[0].seq != last.checked_add(1).ok_or(ResponseMismatch)?
            || p.ledger_id != bundle.ledger_id
            || p.database_epoch != bundle.database_epoch
            || p.total_entries != bundle.total_entries
            || p.snapshot_head_seq != bundle.snapshot_head_seq
            || p.snapshot_head_hash != bundle.snapshot_head_hash
            || p.schema_version != bundle.schema_version
        {
            return Err(ResponseMismatch);
        }
        size += serde_json::to_vec(&p.entries)
            .map_err(|_| CliError::Encode)?
            .len() as u64;
        if size > verify::MAX_BUNDLE_BYTES {
            return Err(ResponseMismatch);
        }
        bundle.entries.extend(p.entries);
        bundle.has_more = p.has_more;
    }
    if bundle.entries.len() as u64 != bundle.total_entries
        || !verify::export_consistent(&bundle, &nonce)?
    {
        return Err(ResponseMismatch);
    }
    let bytes = serde_json::to_vec(&bundle).map_err(|_| CliError::Encode)?;
    if bytes.len() as u64 > verify::MAX_BUNDLE_BYTES {
        return Err(ResponseMismatch);
    }
    save(&out, &bytes)?;
    let output = emit(
        json,
        &serde_json::json!({"auditor_nonce":nonce,"total_entries":bundle.total_entries,"out":out}),
        |v| {
            format!(
                "auditor_nonce  {}\ntotal_entries  {}\n",
                v["auditor_nonce"].as_str().unwrap_or_default(),
                v["total_entries"]
            )
        },
    )?;
    Ok((output, 0))
}

fn sinkhole(command: SinkholeCommand, json: bool) -> Result<(String, u8), CliError> {
    use neuronedge_os_types::{SessionId, SinkholeBoundsV1};
    use SinkholeCommand::*;
    let tenant = |s: &str| TenantId::parse(s).map_err(|_| CliError::Inference);
    let session = |s: &str| SessionId::parse(s).map_err(|_| CliError::Inference);
    let ids = |t: &ObservationTarget| {
        Ok::<_, CliError>((
            tenant(&t.tenant_id)?,
            TaskId::parse(&t.task_id).map_err(|_| CliError::Inference)?,
            session(&t.session_id)?,
        ))
    };
    let (response, success) = match command {
        Engage {
            daemon,
            target,
            ttl_ms,
            max_requests,
            max_capture_bytes,
            no_fallback_hard_kill,
        } => {
            let (tenant_id, task_id, session_id) = ids(&target)?;
            let mut b = SinkholeBoundsV1::default();
            if let Some(n) = ttl_ms {
                b.max_ttl_ms = n
            }
            if let Some(n) = max_requests {
                b.max_requests = n
            }
            if let Some(n) = max_capture_bytes {
                b.max_capture_bytes = n
            }
            b.validate().map_err(|_| CliError::Inference)?;
            let r = call_daemon(
                &daemon,
                &DaemonRequest::EngageSinkhole {
                    tenant_id: tenant_id.clone(),
                    task_id: task_id.clone(),
                    session_id: session_id.clone(),
                    reason: target.reason,
                    bounds: Some(b),
                    fallback_hard_kill: no_fallback_hard_kill.then_some(false),
                },
            )?;
            let ResponsePayload::SinkholeEngaged(ref p) = r else {
                return Err(ResponseMismatch);
            };
            if p.tenant_id != tenant_id || p.task_id != task_id || p.session_id != session_id {
                return Err(ResponseMismatch);
            }
            let ok = !p.session_still_active
                && (!p.escalated_to_hard_kill
                    || (p.containment_complete
                        && p.disposition == Some(ContainmentDisposition::Contained)));
            (r, ok)
        }
        Escalate { daemon, target } => {
            let (tenant_id, task_id, session_id) = ids(&target)?;
            let r = call_daemon(
                &daemon,
                &DaemonRequest::EscalateSinkhole {
                    tenant_id: tenant_id.clone(),
                    task_id: task_id.clone(),
                    session_id: session_id.clone(),
                    reason: target.reason,
                },
            )?;
            let ResponsePayload::SessionContained(ref p) = r else {
                return Err(ResponseMismatch);
            };
            if p.tenant_id != tenant_id || p.task_id != task_id || p.session_id != session_id {
                return Err(ResponseMismatch);
            }
            let ok = p.tombstone_committed
                && p.checkpoint_confirmed
                && p.disposition == ContainmentDisposition::Contained;
            (r, ok)
        }
        Status {
            daemon,
            tenant_id,
            session_id,
        } => {
            let tenant_id = tenant(&tenant_id)?;
            let session_id = session_id.as_deref().map(session).transpose()?;
            let r = call_daemon(
                &daemon,
                &DaemonRequest::SinkholeStatus {
                    tenant_id: tenant_id.clone(),
                    session_id: session_id.clone(),
                },
            )?;
            if !matches!(&r,ResponsePayload::SinkholeStatus{sessions} if sessions.iter().all(|p|p.tenant_id==tenant_id&&session_id.as_ref().is_none_or(|s|s==&p.session_id)))
            {
                return Err(ResponseMismatch);
            }
            (r, true)
        }
        ExportCapture {
            daemon,
            tenant_id,
            session_id,
            out,
        } => {
            let tenant_id = tenant(&tenant_id)?;
            let session_id = session(&session_id)?;
            let ResponsePayload::SinkholeCaptureExport(bundle) = call_daemon(
                &daemon,
                &DaemonRequest::ExportSinkholeCapture {
                    tenant_id: tenant_id.clone(),
                    session_id: session_id.clone(),
                },
            )?
            else {
                return Err(ResponseMismatch);
            };
            if bundle.manifest.tenant_id != tenant_id || bundle.manifest.session_id != session_id {
                return Err(ResponseMismatch);
            }
            let digest = bundle
                .verify(|b| neuronedge_os_crypto_fips::FipsHasher.sha256(b))
                .map_err(|_| ResponseMismatch)?
                .to_oags_string();
            let bytes = serde_json::to_vec(&bundle).map_err(|_| CliError::Encode)?;
            save_new(&out, &bytes)?;
            return Ok((
                emit(
                    json,
                    &serde_json::json!({"out":out,"manifest_digest":digest}),
                    |v| {
                        format!(
                            "Manifest digest  {}\n",
                            v["manifest_digest"].as_str().unwrap_or_default()
                        )
                    },
                )?,
                0,
            ));
        }
    };
    Ok((
        emit(json, &response, render::operator)?,
        if success { 0 } else { EXIT_FAILURE },
    ))
}
fn save_new(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let temp = path.with_file_name(format!(".capture-{}", random_hex()?));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    // Exclusive creation rejects symlinks. Publish only the complete inode.
    let result = f
        .write_all(bytes)
        .and_then(|_| f.sync_all())
        .and_then(|_| fs::hard_link(&temp, path));
    let cleanup = fs::remove_file(&temp);
    result?;
    cleanup?;
    Ok(())
}
