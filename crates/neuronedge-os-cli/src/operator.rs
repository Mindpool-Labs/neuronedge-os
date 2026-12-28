use super::*;
use neuronedge_os_crypto_traits::Csprng;
use neuronedge_os_types::{ContainmentDisposition, TaskId};
use neuronedge_osd::ipc::ReceiptExportPayload;
use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
use CliError::ResponseMismatch;

#[derive(Subcommand)]
pub(super) enum ApprovalCommand {
    List {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        org_id: String,
    },
    Inspect {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        approval_id: String,
    },
    Approve {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        approval_id: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        nonce_file: PathBuf,
        #[arg(long,value_parser=non_blank)]
        idempotency_key: String,
        #[arg(long,value_parser=utc_timestamp)]
        expires_at: String,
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
    Export {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        auditor_nonce: Option<String>,
    },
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
        } => inspect(&daemon, &approval_id)?,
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
            nonce_file,
            idempotency_key,
            expires_at,
            assertion_file,
        } => {
            let nonce = read_nonce(&nonce_file)?;
            let inspected = inspect(&daemon, &approval_id)?;
            let ResponsePayload::ApprovalInspect(a) = inspected else {
                return Err(ResponseMismatch);
            };
            if a.nonce != nonce
                || a.canonical_digest.strip_prefix("sha-256:")
                    != Some(digest.strip_prefix("sha-256:").unwrap_or(&digest))
            {
                return Err(CliError::StaleInspection);
            }
            return Ok((
                submit_approval(
                    daemon,
                    approval_id,
                    nonce,
                    idempotency_key,
                    expires_at,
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
    if !matches!(&r,ResponsePayload::ApprovalInspect(a) if a.approval_id==id && is_digest(&a.canonical_digest))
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
pub(super) fn export(cmd: ReceiptCommand, json: bool) -> Result<String, CliError> {
    let ReceiptCommand::Export {
        daemon,
        out,
        auditor_nonce,
    } = cmd;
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
    emit(
        json,
        &serde_json::json!({"auditor_nonce":nonce,"total_entries":bundle.total_entries,"out":out}),
        |v| {
            format!(
                "auditor_nonce  {}\ntotal_entries  {}\n",
                v["auditor_nonce"].as_str().unwrap_or_default(),
                v["total_entries"]
            )
        },
    )
}
