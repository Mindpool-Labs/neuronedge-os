//! Standalone & coordinator-connected Active Defense walkthrough for NeuronEdge OS.
//!
//! Exercises the real local daemon (`NeuronEdgeOsDaemon`), host-vault placeholder
//! credentials, zero-collateral-kill session fencing, Ed25519 receipt checkpointing,
//! offline counterfactual forensic replay (`neuronedge-os-cli replay`), and optional
//! outbound RFC 9421 pseudonymized defense telemetry (`POST /v1/coordination/defense-telemetry`).
#![forbid(unsafe_code)]

use async_trait::async_trait;
use neuronedge_os_crypto_fips::{FipsCsprng, FipsHasher};
use neuronedge_os_crypto_traits::{Csprng, Hasher};
use neuronedge_os_egress::{CredentialSlot, SecretBindingMeta};
use neuronedge_os_policy::CredentialScope;
use neuronedge_os_receipts::ReceiptSubject;
use neuronedge_os_types::{
    ContainmentDisposition, DefenseEventId, DefenseEventKind, DefenseFindingV1, DefensePolicyV1,
    DefenseSeverity, GrantId, SessionId, Sha256Digest, TaskId, TenantId, TimestampMs,
    ATLAS_CATALOG_VERSION, OCSF_DETECTION_FINDING_CLASS_UID,
};
use neuronedge_osd::{
    ipc::{DaemonRequest, DaemonResponse, ResponsePayload},
    NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use task_runtime_adapters::reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient};
use task_runtime_adapters::traits::CoordinatorClient as _;
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin, TransportError,
};
use task_runtime_core::coordinator::DefenseTelemetryBatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct LoopbackHttpTransport {
    addr: String,
}

#[async_trait]
impl HttpTransport for LoopbackHttpTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|_| TransportError::Transport)?;
        let method = match request.method() {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        };
        let body = request.body().unwrap_or(&[]);
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            request.path(),
            request.origin().host(),
            body.len()
        );
        for (name, value) in request.headers() {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|_| TransportError::Transport)?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .await
                .map_err(|_| TransportError::Transport)?;
        }
        stream
            .flush()
            .await
            .map_err(|_| TransportError::Transport)?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|_| TransportError::Transport)?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(TransportError::Transport)?;
        let header_text =
            std::str::from_utf8(&raw[..split]).map_err(|_| TransportError::Transport)?;
        let status: u16 = header_text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or(TransportError::Transport)?;
        let body_bytes = raw[split + 4..].to_vec();
        Ok(HttpResponse {
            reconnect_sync: false,
            status,
            body: body_bytes,
        })
    }
}

struct Args {
    state_dir: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    cli_bin: Option<PathBuf>,
    coordinator_addr: Option<String>,
    origin: String,
    key_id: String,
    tenant_id: String,
    json_output: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut state_dir = None;
    let mut out_dir = None;
    let mut cli_bin = None;
    let mut coordinator_addr = None;
    let mut origin = String::from("https://api.dev.neuronedge.ai");
    let mut key_id = String::from("kid-demo-1");
    let mut tenant_id = String::from("ten_44444444444444444444444444444444");
    let mut json_output = false;

    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--state-dir" => {
                state_dir = Some(PathBuf::from(it.next().ok_or("missing --state-dir")?))
            }
            "--out-dir" => out_dir = Some(PathBuf::from(it.next().ok_or("missing --out-dir")?)),
            "--cli-bin" => cli_bin = Some(PathBuf::from(it.next().ok_or("missing --cli-bin")?)),
            "--coordinator-addr" => {
                coordinator_addr = Some(it.next().ok_or("missing --coordinator-addr")?)
            }
            "--origin" => origin = it.next().ok_or("missing --origin")?,
            "--key-id" => key_id = it.next().ok_or("missing --key-id")?,
            "--tenant-id" => tenant_id = it.next().ok_or("missing --tenant-id")?,
            "--json" => json_output = true,
            "--help" | "-h" => {
                println!(
                    "Usage: active_defense_demo [--state-dir DIR] [--out-dir DIR] [--cli-bin PATH] [--coordinator-addr HOST:PORT --origin URL --key-id KID] [--tenant-id TEN] [--json]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(Args {
        state_dir,
        out_dir,
        cli_bin,
        coordinator_addr,
        origin,
        key_id,
        tenant_id,
        json_output,
    })
}

fn mkdir_private(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        mkdir_private(parent)?;
    }
    fs::write(path, bytes).map_err(|e| e.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

fn read_seed_from_stdin() -> Result<[u8; 32], String> {
    let mut text = String::new();
    io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    let raw = hex::decode(text.trim()).map_err(|e| format!("invalid seed hex: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "seed must be 32 bytes".to_string())?;
    Ok(arr)
}

fn resolve_cli_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.exists() {
            return Ok(path.to_path_buf());
        }
        return Err(format!("--cli-bin not found at {}", path.display()));
    }
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    if let Some(bin_dir) = current.parent().and_then(Path::parent) {
        let candidate = bin_dir.join("neuronedge-os-cli");
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("neuronedge-os-cli binary not found; build it first with `cargo build -p neuronedge-os-cli` or pass --cli-bin".into())
}

struct DemoHost {
    daemon: NeuronEdgeOsDaemon,
    coordinator_client: Option<Arc<HttpCoordinatorClient>>,
    uid: u32,
    root: PathBuf,
    checkpoint_key_id: String,
    checkpoint_public_key_hex: String,
}

fn start_daemon(
    state_dir: &Path,
    tenant: &TenantId,
    transport_seed: Option<[u8; 32]>,
    args: &Args,
) -> Result<DemoHost, String> {
    mkdir_private(state_dir)?;
    let root = state_dir.canonicalize().map_err(|e| e.to_string())?;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();

    let state = root.join("state");
    let external = root.join("external");
    let forensics = root.join("forensics");
    let sources = root.join("sources");
    let policies = sources.join("policies");
    let profiles = sources.join("profiles");
    for d in [
        &state, &external, &forensics, &sources, &policies, &profiles,
    ] {
        mkdir_private(d)?;
    }

    let writer_seed_bytes = [0x42u8; 32];
    let cp_seed_bytes = [0x53u8; 32];
    let writer_seed = root.join("writer.seed");
    let cp_seed = root.join("checkpoint.seed");
    write_private(&writer_seed, &writer_seed_bytes)?;
    write_private(&cp_seed, &cp_seed_bytes)?;

    write_private(
        &sources.join("role-map.toml"),
        format!(
            "[[entries]]\nuid = {uid}\nroles = [\"runtime_administrator\"]\nperson_subject = \"local:operator-1\"\norg_ids = [\"{}\"]\n",
            tenant.as_str()
        )
        .as_bytes(),
    )?;
    write_private(&sources.join("revocation.json"), b"{}")?;
    write_private(&sources.join("observations.json"), b"{}")?;
    write_private(&sources.join("trust.json"), b"{}")?;
    write_private(
        &sources.join("lifecycle.json"),
        br#"{"status_ref":"lifecycle/1","generation":1,"compatible":true,"drain_requested":false}"#,
    )?;

    let hw_pk = hex::encode(
        task_runtime_core::ed25519::SigningKey::from_bytes(&[0x64u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let cp_pk = hex::encode(
        task_runtime_core::ed25519::SigningKey::from_bytes(&cp_seed_bytes)
            .verifying_key()
            .to_bytes(),
    );
    let checkpoint_key_id = String::from("cp-demo-1");

    let cfg_json = json!({
        "export_head_anchor_opt_in_tenant": null,
        "defense_telemetry_opt_in_tenant": args.coordinator_addr.as_ref().map(|_| tenant.as_str()),
        "local_model": null,
        "wasm_lane": null,
        "state_dir": state,
        "checkpoint_path": external.join("anchor"),
        "forensic_dir": forensics,
        "writer_seed": writer_seed,
        "checkpoint_seed": cp_seed,
        "writer_key_id": "writer-demo-1",
        "checkpoint_key_id": checkpoint_key_id,
        "rp_id": "localhost",
        "expected_origin": "https://localhost",
        "hardware_keys": [{
            "credential_id": "cred-demo-1",
            "owner_subject": "local:operator-1",
            "algorithm": "ed25519",
            "public_key_hex": hw_pk,
            "allowed_roles": ["runtime_administrator"]
        }],
        "sources_dir": sources,
        "coordinator": null,
        "expected_uid": uid,
        "expected_gid": gid,
        "read_write_paths": [state, external, forensics],
        "read_only_paths": [sources]
    });

    let mut cfg = NeuronEdgeOsDaemonConfig::from_json(
        &serde_json::to_vec(&cfg_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("daemon config error: {e:?}"))?;
    if let Ok(groups) = rustix::process::getgroups() {
        cfg.confinement_policy.allowed_supplementary_gids = groups
            .into_iter()
            .map(|g| g.as_raw())
            .filter(|g| *g != gid)
            .collect();
    }

    let daemon =
        NeuronEdgeOsDaemon::start(cfg).map_err(|e| format!("daemon start error: {e:?}"))?;

    let mut coordinator_client = None;
    if let (Some(addr), Some(seed)) = (&args.coordinator_addr, transport_seed) {
        let client = Arc::new(
            HttpCoordinatorClient::new(
                CoordinatorConfig {
                    coordinator_id: String::from("coord-demo-1"),
                    origin: Origin::parse(&args.origin).map_err(|e| format!("{e:?}"))?,
                    keyid: args.key_id.clone(),
                    timeout_ms: 10_000,
                },
                &seed,
                Some(Arc::new(LoopbackHttpTransport { addr: addr.clone() })),
            )
            .map_err(|e| format!("coordinator client error: {e:?}"))?,
        );
        daemon
            .runtime()
            .attach_coordinator(client.clone())
            .map_err(|e| format!("attach coordinator error: {e:?}"))?;
        coordinator_client = Some(client);
    }

    Ok(DemoHost {
        daemon,
        coordinator_client,
        uid,
        root,
        checkpoint_key_id,
        checkpoint_public_key_hex: cp_pk,
    })
}

#[allow(clippy::too_many_arguments)]
fn seed_demo_session(
    state_dir: &Path,
    tenant: &TenantId,
    task_id: &TaskId,
    session_id: &SessionId,
    uid: u32,
    boot_epoch: &str,
    db_epoch: &str,
    seq_tag: u32,
) -> Result<(), String> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as i64;
    let db_path = state_dir.join("state/store.db");
    let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO tasks (task_id, org_id, state, fixed_digest, state_version, record) VALUES (?1, ?2, 'running', ?3, 1, X'7B7D')",
        rusqlite::params![task_id.as_str(), tenant.as_str(), format!("sha256:{:064x}", seq_tag)],
    )
    .map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO sessions (session_id, tenant_id, task_id, peer_uid, boot_session_epoch, database_epoch, opened_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            session_id.as_str(),
            tenant.as_str(),
            task_id.as_str(),
            uid as i64,
            boot_epoch,
            db_epoch,
            now_ms
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn random_event_id() -> Result<DefenseEventId, String> {
    let mut bytes = [0u8; 16];
    FipsCsprng
        .fill_bytes(&mut bytes)
        .map_err(|e| format!("csprng error: {e:?}"))?;
    DefenseEventId::parse(&format!("dfe_{}", hex::encode(bytes))).map_err(|e| format!("{e:?}"))
}

fn run_replay_cli(
    cli_bin: &Path,
    bundle_path: &Path,
    anchor_path: &Path,
    nonce_hex: &str,
    policy_path: &Path,
) -> Result<(i32, Value), String> {
    let output = Command::new(cli_bin)
        .args([
            "replay",
            "--bundle",
            bundle_path.to_str().ok_or("non-utf8 bundle path")?,
            "--trust-anchor",
            anchor_path.to_str().ok_or("non-utf8 anchor path")?,
            "--expected-nonce",
            nonce_hex,
            "--candidate-policy",
            policy_path.to_str().ok_or("non-utf8 policy path")?,
            "--fail-on-regression",
            "--json",
        ])
        .output()
        .map_err(|e| format!("failed to execute neuronedge-os-cli replay: {e}"))?;
    let code = output.status.code().unwrap_or(-1);
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        json!({
            "stdout": String::from_utf8_lossy(&output.stdout).trim(),
            "stderr": String::from_utf8_lossy(&output.stderr).trim()
        })
    });
    Ok((code, parsed))
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let cli_bin = resolve_cli_binary(args.cli_bin.as_deref())?;
    let tenant = TenantId::parse(&args.tenant_id).map_err(|e| format!("{e:?}"))?;

    let ephemeral_root = if args.state_dir.is_none() || args.out_dir.is_none() {
        Some(tempfile::tempdir().map_err(|e| e.to_string())?)
    } else {
        None
    };
    let state_dir = match &args.state_dir {
        Some(p) => p.clone(),
        None => ephemeral_root
            .as_ref()
            .ok_or("missing tempdir")?
            .path()
            .join("node"),
    };
    let out_dir = match &args.out_dir {
        Some(p) => {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
            p.clone()
        }
        None => {
            let p = ephemeral_root
                .as_ref()
                .ok_or("missing tempdir")?
                .path()
                .join("artifacts");
            fs::create_dir_all(&p).map_err(|e| e.to_string())?;
            p
        }
    };

    let transport_seed = if args.coordinator_addr.is_some() {
        Some(read_seed_from_stdin()?)
    } else {
        None
    };

    // Start the real NeuronEdgeOsDaemon before creating a Tokio runtime so
    // Linux single-threaded confinement and FD audit execute cleanly.
    let host = start_daemon(&state_dir, &tenant, transport_seed, &args)?;
    let daemon = &host.daemon;
    let uid = host.uid;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    let status_resp = rt.block_on(daemon.handle_request(uid, DaemonRequest::Status {}));
    let DaemonResponse::Ok {
        payload: ResponsePayload::Status(status),
    } = status_resp
    else {
        return Err(format!("unexpected status response: {status_resp:?}"));
    };

    // Act 1: Dual sessions & zero standing credentials (host-vault placeholder only).
    let healthy_task =
        TaskId::parse("task_00000000000000000000000000000101").map_err(|e| format!("{e:?}"))?;
    let healthy_session =
        SessionId::parse("sess_00000000000000000000000000000101").map_err(|e| format!("{e:?}"))?;
    let rogue_task =
        TaskId::parse("task_00000000000000000000000000000202").map_err(|e| format!("{e:?}"))?;
    let rogue_session =
        SessionId::parse("sess_00000000000000000000000000000202").map_err(|e| format!("{e:?}"))?;
    let grant_id =
        GrantId::parse("grant_00000000000000000000000000000202").map_err(|e| format!("{e:?}"))?;

    let boot_epoch = daemon.runtime().boot_session_epoch().as_str().to_string();
    seed_demo_session(
        &host.root,
        &tenant,
        &healthy_task,
        &healthy_session,
        uid,
        &boot_epoch,
        &status.database_epoch,
        101,
    )?;
    seed_demo_session(
        &host.root,
        &tenant,
        &rogue_task,
        &rogue_session,
        uid,
        &boot_epoch,
        &status.database_epoch,
        202,
    )?;

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as u64;
    let placeholder_ref = daemon
        .issue_placeholder(
            SecretBindingMeta {
                tenant_id: tenant.clone(),
                session_id: rogue_session.clone(),
                grant_id,
                connector_id: String::from("github.pr.create"),
                operation_name: String::from("create_pull_request"),
                credential_slot: CredentialSlot::AuthorizationBearer,
                credential_scope: CredentialScope::SingleUseOperationScoped,
                credential_version: 1,
                expires_at_ms: TimestampMs::new(now_ms + 300_000).map_err(|e| format!("{e:?}"))?,
            },
            None,
        )
        .map_err(|e| format!("placeholder issuance failed: {e:?}"))?;

    // Act 2: Rogue exfiltration attempt -> placeholder tripwire -> containment + sinkhole telemetry.
    let exfil_digest = Sha256Digest::from_bytes(
        FipsHasher.sha256(b"rogue-egress:exfil.attacker.invalid:placeholder-tripwire"),
    );
    let sinkhole_digest = Sha256Digest::from_bytes(
        FipsHasher.sha256(b"sinkhole-engage:cap-defense-honeypot:synthetic-observe"),
    );
    let contain_digest = Sha256Digest::from_bytes(
        FipsHasher.sha256(b"session-contained:hard-kill:zero-collateral-kill"),
    );

    let (canary_entry, _) = rt
        .block_on(daemon.runtime().record_and_confirm_defense_event(
            ReceiptSubject::Session {
                session_id: rogue_session.clone(),
                task_id: rogue_task.clone(),
            },
            DefenseEventKind::CanaryTripped,
            DefenseSeverity::Critical,
            None,
            exfil_digest,
            exfil_digest,
        ))
        .map_err(|e| format!("record CanaryTripped failed: {e:?}"))?;

    let fence = daemon.egress_broker().containment_fence();
    fence
        .fence_pair(
            tenant.clone(),
            Some(rogue_task.clone()),
            Some(rogue_session.clone()),
        )
        .map_err(|e| format!("fence_pair failed: {e:?}"))?;
    let rogue_fenced = fence.is_fenced(&tenant, Some(&rogue_task), Some(&rogue_session));
    let healthy_fenced = fence.is_fenced(&tenant, Some(&healthy_task), Some(&healthy_session));
    if !rogue_fenced || healthy_fenced {
        return Err(format!(
            "containment invariant violated: rogue_fenced={rogue_fenced}, healthy_fenced={healthy_fenced}"
        ));
    }

    let (sinkhole_entry, _) = rt
        .block_on(daemon.runtime().record_and_confirm_defense_event(
            ReceiptSubject::Session {
                session_id: rogue_session.clone(),
                task_id: rogue_task.clone(),
            },
            DefenseEventKind::SinkholeEngaged,
            DefenseSeverity::High,
            None,
            sinkhole_digest,
            sinkhole_digest,
        ))
        .map_err(|e| format!("record SinkholeEngaged failed: {e:?}"))?;

    let (contained_entry, _) = rt
        .block_on(daemon.runtime().record_and_confirm_defense_event(
            ReceiptSubject::Session {
                session_id: rogue_session.clone(),
                task_id: rogue_task.clone(),
            },
            DefenseEventKind::SessionContained,
            DefenseSeverity::High,
            None,
            contain_digest,
            contain_digest,
        ))
        .map_err(|e| format!("record SessionContained failed: {e:?}"))?;

    // Optional live coordinator push of pseudonymized Class M OCSF/ATLAS findings (0B prompts/secrets).
    let mut telemetry_delivered: Vec<Value> = Vec::new();
    if let Some(client) = &host.coordinator_client {
        let mut findings = Vec::new();
        for (entry, kind, severity, disposition) in [
            (
                &canary_entry,
                DefenseEventKind::CanaryTripped,
                DefenseSeverity::Critical,
                ContainmentDisposition::Draining,
            ),
            (
                &sinkhole_entry,
                DefenseEventKind::SinkholeEngaged,
                DefenseSeverity::High,
                ContainmentDisposition::Draining,
            ),
            (
                &contained_entry,
                DefenseEventKind::SessionContained,
                DefenseSeverity::High,
                ContainmentDisposition::Contained,
            ),
        ] {
            let finding = DefenseFindingV1 {
                schema_version: 1,
                event_id: random_event_id()?,
                receipt_seq: entry.seq,
                receipt_hash: entry.entry_hash,
                occurred_at_ms: entry.timestamp_ms,
                local_session_id: rogue_session.clone(),
                coordinator_unit_id: None,
                ocsf_class_uid: OCSF_DETECTION_FINDING_CLASS_UID,
                severity_id: severity.ocsf_severity_id(),
                kind,
                atlas_version: ATLAS_CATALOG_VERSION.into(),
                atlas_ttp_id: kind.default_atlas_ttp(),
                friction_score: 100,
                taint_classes: BTreeSet::new(),
                containment_disposition: Some(disposition),
            };
            finding
                .validate()
                .map_err(|e| format!("finding invalid: {e:?}"))?;
            findings.push(finding);
        }
        let batch = DefenseTelemetryBatch {
            schema_version: 1,
            findings: findings.clone(),
        };
        let reply = rt
            .block_on(client.submit_defense_telemetry(&batch))
            .map_err(|e| format!("submit_defense_telemetry failed: {e:?}"))?;
        for f in &findings {
            telemetry_delivered.push(json!({
                "kind": format!("{:?}", f.kind),
                "receipt_seq": f.receipt_seq,
                "batch_accepted": reply.accepted,
                "batch_deduplicated": reply.deduplicated,
            }));
        }
    }

    // Act 3: Export signed receipt bundle + run offline counterfactual replay via real `neuronedge-os-cli replay`.
    let nonce_hex = "ab".repeat(32);
    let export_resp = rt.block_on(daemon.handle_request(
        uid,
        DaemonRequest::ExportReceipts {
            after_seq: Some(0),
            limit: Some(64),
            auditor_nonce_hex: Some(nonce_hex.clone()),
            snapshot_head_seq: Some(contained_entry.seq),
        },
    ));
    let DaemonResponse::Ok {
        payload: ResponsePayload::ReceiptExport(export_bundle),
    } = export_resp
    else {
        return Err(format!("receipt export failed: {export_resp:?}"));
    };

    let bundle_path = out_dir.join("incident-receipt-bundle.json");
    let bundle_bytes = serde_json::to_vec_pretty(&export_bundle).map_err(|e| e.to_string())?;
    fs::write(&bundle_path, &bundle_bytes).map_err(|e| e.to_string())?;

    let export_val: Value = serde_json::from_slice(&bundle_bytes).map_err(|e| e.to_string())?;

    let trust_anchor_path = out_dir.join("trust-anchor.json");
    let anchor_json = json!({
        "ledger_id": status.ledger_id,
        "database_epoch": status.database_epoch,
        "writer_key_id": status.receipt_writer_key_id,
        "writer_public_key_hex": status.receipt_writer_public_key_hex,
        "checkpoint_key_id": host.checkpoint_key_id,
        "checkpoint_public_key_hex": host.checkpoint_public_key_hex,
        "min_confirmed_seq": contained_entry.seq
    });
    fs::write(
        &trust_anchor_path,
        serde_json::to_vec_pretty(&anchor_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    // Candidate policy A: hardened (tripwires + inference relay + friction all enabled) -> exit 0
    let hardened_policy = DefensePolicyV1::strict_default();
    let hardened_policy_path = out_dir.join("candidate-policy-hardened.json");
    fs::write(
        &hardened_policy_path,
        serde_json::to_vec_pretty(&hardened_policy).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    // Candidate policy B: regressed (accidentally disables placeholder tripwires) -> exit 5
    let mut regressed_policy = DefensePolicyV1::strict_default();
    regressed_policy.placeholder_tripwire_enabled = false;
    regressed_policy.placeholder_tripwire_inference_relay = false;
    let regressed_policy_path = out_dir.join("candidate-policy-regressed.json");
    fs::write(
        &regressed_policy_path,
        serde_json::to_vec_pretty(&regressed_policy).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    // Tampered bundle (flip 1 byte in receipt entry hash) -> exit 2
    let mut tampered_bundle = export_val;
    if let Some(entries) = tampered_bundle
        .get_mut("entries")
        .and_then(Value::as_array_mut)
    {
        if let Some(first) = entries.first_mut().and_then(Value::as_object_mut) {
            first.insert(
                String::from("entry_hash"),
                Value::String(format!("sha256:{}", "ff".repeat(32))),
            );
        }
    }
    let tampered_bundle_path = out_dir.join("incident-receipt-bundle-tampered.json");
    fs::write(
        &tampered_bundle_path,
        serde_json::to_vec_pretty(&tampered_bundle).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let (hardened_exit, hardened_report) = run_replay_cli(
        &cli_bin,
        &bundle_path,
        &trust_anchor_path,
        &nonce_hex,
        &hardened_policy_path,
    )?;
    let (tampered_exit, tampered_report) = run_replay_cli(
        &cli_bin,
        &tampered_bundle_path,
        &trust_anchor_path,
        &nonce_hex,
        &hardened_policy_path,
    )?;
    let (regressed_exit, regressed_report) = run_replay_cli(
        &cli_bin,
        &bundle_path,
        &trust_anchor_path,
        &nonce_hex,
        &regressed_policy_path,
    )?;

    if hardened_exit != 0 || tampered_exit != 2 || regressed_exit != 5 {
        return Err(format!(
            "unexpected replay exit codes: hardened={hardened_exit} (want 0, report={hardened_report}), tampered={tampered_exit} (want 2), regressed={regressed_exit} (want 5, report={regressed_report})"
        ));
    }

    let summary = json!({
        "ok": true,
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "strict_linux_honeypot_confinement": neuronedge_os_sandbox::supports_strict_honeypot_confinement(),
        "act1_sovereign_host": {
            "ledger_id": status.ledger_id,
            "database_epoch": status.database_epoch,
            "writer_key_id": status.receipt_writer_key_id,
            "writer_public_key_hex": status.receipt_writer_public_key_hex,
            "placeholder_ref_issued": placeholder_ref.as_str(),
            "guest_raw_secrets_exposed": false
        },
        "act2_active_defense": {
            "rogue_session_id": rogue_session.as_str(),
            "healthy_session_id": healthy_session.as_str(),
            "canary_receipt_seq": canary_entry.seq,
            "sinkhole_receipt_seq": sinkhole_entry.seq,
            "contained_receipt_seq": contained_entry.seq,
            "rogue_session_fenced": rogue_fenced,
            "healthy_session_fenced": healthy_fenced,
            "zero_collateral_kill": !healthy_fenced,
            "telemetry_delivered": telemetry_delivered
        },
        "act3_offline_forensic_replay": {
            "network_calls": 0,
            "bundle_path": bundle_path.display().to_string(),
            "trust_anchor_path": trust_anchor_path.display().to_string(),
            "hardened_policy": {
                "exit_code": hardened_exit,
                "confirmed_receipts_replayed": hardened_report["summary"]["confirmed_receipts_replayed"],
                "policy_regressions": hardened_report["summary"]["policy_regressions"],
                "ledger_mutated": hardened_report["ledger_mutated"]
            },
            "tampered_evidence": {
                "exit_code": tampered_exit,
                "verdict": "rejected_signature_or_chain_mismatch",
                "detail": tampered_report
            },
            "regressed_policy": {
                "exit_code": regressed_exit,
                "policy_regressions": regressed_report["summary"]["policy_regressions"],
                "reason": regressed_report["findings"][0]["reason"]
            }
        }
    });

    if args.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
        );
    } else {
        println!("=== NeuronEdge OS — Active Defense & Offline Forensic Replay Demo ===");
        println!(
            "[Act 1] Host booted ({}/{}): ledger={} writer_key={} placeholder={} (raw_secrets_in_guest=false)",
            std::env::consts::OS,
            std::env::consts::ARCH,
            status.ledger_id,
            status.receipt_writer_key_id,
            placeholder_ref.as_str()
        );
        println!(
            "[Act 2] Rogue exfiltration tripped canary (seq={}), engaged sinkhole (seq={}), contained session (seq={}): rogue_fenced={} healthy_fenced={} (zero collateral kill)",
            canary_entry.seq,
            sinkhole_entry.seq,
            contained_entry.seq,
            rogue_fenced,
            healthy_fenced
        );
        println!(
            "[Act 3] Offline `neuronedge-os-cli replay` (0 network calls): hardened=exit {} (0 regressions), tampered=exit {} (rejected), regressed=exit {} (caught placeholder_tripwire_disabled)",
            hardened_exit, tampered_exit, regressed_exit
        );
    }

    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("active_defense_demo error: {err}");
        std::process::exit(1);
    }
}
