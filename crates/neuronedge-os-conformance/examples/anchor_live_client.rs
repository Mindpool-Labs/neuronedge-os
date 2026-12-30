//! Loopback interoperability client exercising `NeuronEdgeOsDaemon` and
//! `Runtime::anchor_receipt_head` over real RFC 9421 HTTP.
#![forbid(unsafe_code)]

use async_trait::async_trait;
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_receipts::ReceiptSubject;
use neuronedge_os_types::{
    DefenseEventKind, DefenseSeverity, SessionId, Sha256Digest, TaskId, TenantId,
};
use neuronedge_osd::{
    ipc::{DaemonRequest, DaemonResponse, ResponsePayload},
    NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig,
};
use serde_json::json;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use task_runtime_adapters::reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient};
use task_runtime_adapters::transport::{
    HttpMethod, HttpRequest, HttpResponse, HttpTransport, Origin, TransportError,
};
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
    state_dir: PathBuf,
    addr: String,
    origin: String,
    key_id: String,
    tenant_id: String,
    mode: String,
    opt_in: bool,
    seq_hint: u32,
}

fn parse_args() -> Result<Args, String> {
    let mut state_dir = None;
    let mut addr = String::from("127.0.0.1:0");
    let mut origin = String::from("https://coordinator.example.invalid");
    let mut key_id = String::from("kid-live-1");
    let mut tenant_id = String::from("ten_22222222222222222222222222222222");
    let mut mode = String::new();
    let mut opt_in = false;
    let mut seq_hint = 1u32;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--state-dir" => {
                state_dir = Some(PathBuf::from(it.next().ok_or("missing --state-dir")?))
            }
            "--addr" => addr = it.next().ok_or("missing --addr")?,
            "--origin" => origin = it.next().ok_or("missing --origin")?,
            "--key-id" => key_id = it.next().ok_or("missing --key-id")?,
            "--tenant-id" => tenant_id = it.next().ok_or("missing --tenant-id")?,
            "--mode" => mode = it.next().ok_or("missing --mode")?,
            "--opt-in" => opt_in = true,
            "--seq-hint" => {
                seq_hint = it
                    .next()
                    .ok_or("missing --seq-hint")?
                    .parse()
                    .map_err(|_| "bad --seq-hint")?
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }
    Ok(Args {
        state_dir: state_dir.ok_or("missing --state-dir")?,
        addr,
        origin,
        key_id,
        tenant_id,
        mode,
        opt_in,
        seq_hint,
    })
}

fn read_seed_from_stdin() -> Result<[u8; 32], String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let bytes = hex::decode(input.trim()).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| String::from("seed must be 32 bytes hex"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if !path.exists() {
        fs::write(path, bytes).map_err(|e| e.to_string())?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn mkdir_private(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| e.to_string())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(())
}

fn open_daemon(
    root: &Path,
    tenant: &TenantId,
    opt_in: bool,
    transport_seed: Option<[u8; 32]>,
    args: &Args,
) -> Result<(NeuronEdgeOsDaemon, u32), String> {
    mkdir_private(root)?;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let state = root.join("state");
    let external = root.join("external");
    let sources = root.join("sources");
    let policies = sources.join("policies");
    let profiles = sources.join("profiles");
    for d in [&state, &external, &sources, &policies, &profiles] {
        mkdir_private(d)?;
    }
    let writer_seed = root.join("writer.seed");
    let cp_seed = root.join("checkpoint.seed");
    write_private(&writer_seed, &[0x42u8; 32])?;
    write_private(&cp_seed, &[0x53u8; 32])?;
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
    let cfg_json = json!({
        "export_head_anchor_opt_in_tenant": opt_in.then_some(tenant.as_str()),
        "defense_telemetry_opt_in_tenant": null,
        "local_model": null,
        "wasm_lane": null,
        "state_dir": state,
        "checkpoint_path": external.join("anchor"),
        "writer_seed": writer_seed,
        "checkpoint_seed": cp_seed,
        "writer_key_id": "writer-live-1",
        "checkpoint_key_id": "cp-live-1",
        "rp_id": "localhost",
        "expected_origin": "https://localhost",
        "hardware_keys": [{
            "credential_id": "cred-live-1",
            "owner_subject": "local:operator-1",
            "algorithm": "ed25519",
            "public_key_hex": hw_pk,
            "allowed_roles": ["runtime_administrator"]
        }],
        "sources_dir": sources,
        "coordinator": null,
        "expected_uid": uid,
        "expected_gid": gid,
        "read_write_paths": [state, external],
        "read_only_paths": [sources]
    });
    let mut cfg = NeuronEdgeOsDaemonConfig::from_json(
        &serde_json::to_vec(&cfg_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("config error: {e:?}"))?;
    if let Ok(groups) = rustix::process::getgroups() {
        cfg.confinement_policy.allowed_supplementary_gids =
            groups.into_iter().map(|g| g.as_raw()).collect();
    }
    let daemon =
        NeuronEdgeOsDaemon::start(cfg).map_err(|e| format!("daemon start error: {e:?}"))?;
    if let Some(seed) = transport_seed {
        let client = HttpCoordinatorClient::new(
            CoordinatorConfig {
                coordinator_id: String::from("coord-live-1"),
                origin: Origin::parse(&args.origin).map_err(|e| format!("{e:?}"))?,
                keyid: args.key_id.clone(),
                timeout_ms: 10_000,
            },
            &seed,
            Some(Arc::new(LoopbackHttpTransport {
                addr: args.addr.clone(),
            })),
        )
        .map_err(|e| format!("coordinator client error: {e:?}"))?;
        daemon
            .runtime()
            .attach_coordinator(Arc::new(client))
            .map_err(|e| format!("attach coordinator error: {e:?}"))?;
    }
    Ok((daemon, uid))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let tenant = TenantId::parse(&args.tenant_id).map_err(|e| format!("{e:?}"))?;
    match args.mode.as_str() {
        "init" => {
            let (daemon, uid) = open_daemon(&args.state_dir, &tenant, false, None, &args)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let resp = rt.block_on(daemon.handle_request(uid, DaemonRequest::Status {}));
            let DaemonResponse::Ok {
                payload: ResponsePayload::Status(status),
            } = resp
            else {
                return Err(format!("unexpected status response: {resp:?}"));
            };
            println!(
                "{}",
                json!({
                    "ok": true,
                    "ledger_id": status.ledger_id,
                    "database_epoch": status.database_epoch,
                    "writer_key_id": status.receipt_writer_key_id,
                    "writer_public_key_hex": status.receipt_writer_public_key_hex
                })
            );
            Ok(())
        }
        "append-receipt" => {
            let (daemon, uid) = open_daemon(&args.state_dir, &tenant, false, None, &args)?;
            let (_ledger, epoch) = daemon
                .runtime()
                .hardware_identity()
                .map_err(|e| format!("{e:?}"))?;
            let task_str = format!("task_{:032x}", args.seq_hint);
            let sess_str = format!("sess_{:032x}", args.seq_hint);
            let task_id = TaskId::parse(&task_str).map_err(|e| format!("{e:?}"))?;
            let session_id = SessionId::parse(&sess_str).map_err(|e| format!("{e:?}"))?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_millis() as i64;
            let db_path = args.state_dir.join("state/store.db");
            let conn = rusqlite::Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO tasks (task_id, org_id, state, fixed_digest, state_version, record) VALUES (?1, ?2, 'running', ?3, 1, X'7B7D')",
                rusqlite::params![task_str, tenant.as_str(), format!("sha256:{:064x}", args.seq_hint)],
            )
            .map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO sessions (session_id, tenant_id, task_id, peer_uid, boot_session_epoch, database_epoch, opened_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    sess_str,
                    tenant.as_str(),
                    task_str,
                    uid as i64,
                    daemon.runtime().boot_session_epoch().as_str(),
                    epoch,
                    now_ms
                ],
            )
            .map_err(|e| e.to_string())?;
            drop(conn);
            let digest = Sha256Digest::from_bytes(
                FipsHasher.sha256(format!("interop-receipt-{}", args.seq_hint).as_bytes()),
            );
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let (entry, _) = rt
                .block_on(daemon.runtime().record_and_confirm_defense_event(
                    ReceiptSubject::Session {
                        session_id,
                        task_id,
                    },
                    DefenseEventKind::SessionContained,
                    DefenseSeverity::High,
                    None,
                    digest,
                    digest,
                ))
                .map_err(|e| format!("{e:?}"))?;
            println!(
                "{}",
                json!({
                    "ok": true,
                    "seq": entry.seq,
                    "entry_hash": entry.entry_hash.to_oags_string()
                })
            );
            Ok(())
        }
        "anchor" => {
            let seed = read_seed_from_stdin()?;
            let (daemon, uid) =
                open_daemon(&args.state_dir, &tenant, args.opt_in, Some(seed), &args)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let resp = rt.block_on(
                daemon.handle_request(uid, DaemonRequest::AnchorReceiptHead { tenant_id: tenant }),
            );
            match resp {
                DaemonResponse::Ok {
                    payload: ResponsePayload::ReceiptHeadAnchored(payload),
                } => {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "ok": true,
                            "payload": payload
                        }))
                        .map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                DaemonResponse::Err { code, message } => {
                    println!(
                        "{}",
                        json!({
                            "ok": false,
                            "code": code,
                            "message": message
                        })
                    );
                    std::process::exit(2);
                }
                other => Err(format!("unexpected anchor response: {other:?}")),
            }
        }
        other => Err(format!("unknown mode: {other}")),
    }
}
